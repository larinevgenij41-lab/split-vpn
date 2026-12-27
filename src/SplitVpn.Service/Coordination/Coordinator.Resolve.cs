using Microsoft.Extensions.Logging;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Windows.Operations;

namespace SplitVpn.Service.Coordination;

public sealed partial class Coordinator
{
    internal const int MaxServerResolutions = 4;

    /// <summary>
    /// Сколько адресов сервера берётся из ответа DNS. Каждый получает маршрут мимо туннеля и разрешение в фильтрах:
    /// без предела DNS чужой сети открыл бы прямой путь к сотням узлов.
    /// </summary>
    internal const int MaxServerAddresses = 8;

    private static readonly TimeSpan ServerResolveRetry = TimeSpan.FromSeconds(10);
    private readonly Dictionary<Guid, ServerResolution> _serverResolutions = [];
    private readonly HashSet<Task> _serverResolveTasks = [];
    private CancellationToken _serverResolveLifetime;

    private sealed class ServerResolution(TunnelFacts tunnel, string host, string context, CancellationTokenSource stop)
    {
        public TunnelFacts Tunnel { get; } = tunnel;
        public string Host { get; } = host;
        public string Context { get; } = context;
        public CancellationTokenSource Stop { get; } = stop;
        public Task Work { get; set; } = Task.CompletedTask;
    }

    /// <summary>Только запускает сеть: очередь актора не ждёт DNS и может принять отключение.</summary>
    private void StartServerResolutions()
    {
        _serverResolveTasks.RemoveWhere(t => t.IsCompleted);
        foreach (var resolution in _serverResolutions.Values.ToList())
        {
            if (!IsCurrentResolution(resolution))
            {
                CancelServerResolution(resolution);
            }
        }

        if (Facts.Primary is not { } primary || _state.Intent == Intent.Off || _state.ProtectionSuspended)
        {
            return;
        }

        foreach (var tunnel in Facts.Tunnels.Values)
        {
            if (_serverResolutions.Count >= MaxServerResolutions)
            {
                break;
            }

            if (tunnel.ServerResolving || !ResolveDue(tunnel)
                || !TryParseServer(_settings.Profile(tunnel.ProfileId), out var server) || server.IsIpLiteral)
            {
                continue;
            }

            var servers = ServiceDnsAddresses();
            var resolution = new ServerResolution(tunnel, server.Host, ServerResolutionContext(tunnel),
                CancellationTokenSource.CreateLinkedTokenSource(_serverResolveLifetime));
            _serverResolutions.Add(tunnel.ProfileId, resolution);
            tunnel.ServerResolving = true;
            tunnel.ServerResolveStartedUtc ??= _deps.Time.GetUtcNow();
            var token = resolution.Stop.Token;
            resolution.Work = Task.Run(async () =>
            {
                IReadOnlyList<uint> addresses = [];
                Exception? failure = null;
                try
                {
                    addresses = await _deps.Resolver.ResolveAsync(server.Host, servers, primary.InterfaceIndex, token).WaitAsync(token);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return;
                }
                catch (Exception ex)
                {
                    failure = ex;
                }

                if (!token.IsCancellationRequested)
                {
                    TryEnqueue("ServerResolved", () => OnServerResolvedAsync(resolution, addresses, failure, _serverResolveLifetime));
                }
            }, CancellationToken.None);
            _serverResolveTasks.Add(resolution.Work);
        }
    }

    private string ServerResolutionContext(TunnelFacts tunnel)
    {
        var profile = _settings.Profile(tunnel.ProfileId);
        var primary = Facts.Primary;
        return $"{profile?.Protocol}|{profile?.Server}|{primary?.Luid}|{primary?.InterfaceIndex}|{primary?.DefaultGateway}|{string.Join(',', primary?.Addresses ?? [])}|{string.Join(',', ServiceDnsAddresses())}";
    }

    private bool IsCurrentResolution(ServerResolution resolution) =>
        _state.Intent != Intent.Off && !_state.ProtectionSuspended && Facts.Primary is not null
        && Facts.Tunnels.TryGetValue(resolution.Tunnel.ProfileId, out var current) && ReferenceEquals(current, resolution.Tunnel)
        && ServerResolutionContext(current) == resolution.Context;

    private async Task OnServerResolvedAsync(ServerResolution resolution, IReadOnlyList<uint> addresses, Exception? failure, CancellationToken token)
    {
        var tunnel = resolution.Tunnel;
        if (!_serverResolutions.TryGetValue(tunnel.ProfileId, out var pending) || !ReferenceEquals(pending, resolution))
        {
            return;
        }

        _serverResolutions.Remove(tunnel.ProfileId);
        tunnel.ServerResolving = false;
        resolution.Stop.Dispose();
        if (!IsCurrentResolution(resolution))
        {
            StartServerResolutions();
            return;
        }

        var answered = addresses.Count > 0;
        addresses = UsableServerAddresses(tunnel, resolution.Host, addresses);
        tunnel.ServerResolvedUtc = _deps.Time.GetUtcNow();
        tunnel.NextServerResolveAt = tunnel.ServerResolvedUtc + (addresses.Count == 0 ? ServerResolveRetry : ServerResolveInterval);
        tunnel.FailedDialsSinceResolve = 0;
        if (failure is not null)
        {
            _deps.Logger.LogWarning(failure, "Не удалось разрешить адрес VPN-сервера {Name}", tunnel.Name);
        }

        if (addresses.Count == 0 && tunnel.ServerAddresses.Count == 0)
        {
            // Адреса нет ни свежего, ни сохранённого: без него дозвона не будет, и туннель висел бы
            // в «Подключении» без объяснения (опечатка в имени, истёкший домен, DNS сети не отвечает).
            var text = answered
                ? $"«{tunnel.Name}»: у сервера {resolution.Host} нет допустимых адресов (отброшены {tunnel.DroppedServerAddresses}). Проверьте имя сервера и сеть."
                : $"«{tunnel.Name}»: не удалось найти адрес сервера {resolution.Host}. Проверьте имя сервера в «Подключениях» и интернет.";
            if (tunnel.LastErrorText != text)
            {
                Journal("Ошибка", $"{text} Повтор через {ServerResolveRetry.TotalSeconds:F0} с.");
                _deps.Logger.LogWarning("Адрес VPN-сервера {Name} не найден", tunnel.Name);
            }

            tunnel.LastErrorCategory = ErrorCategory.NameResolution;
            tunnel.LastErrorCode = null;
            tunnel.LastErrorText = text;
        }
        else if (addresses.Count > 0 && tunnel.LastErrorCategory == ErrorCategory.NameResolution && tunnel.LastErrorCode is null)
        {
            tunnel.LastErrorCategory = ErrorCategory.None;
            tunnel.LastErrorText = null;
        }

        if (addresses.Count > 0)
        {
            if (!addresses.Order().SequenceEqual(tunnel.ServerAddresses.Order()))
            {
                Journal("Сведения", $"Адреса VPN-сервера «{tunnel.Name}»: " + string.Join(", ", addresses.Select(Ipv4.Format)));
            }

            // Пока сеанс есть, новые адреса только запоминаются: открытым остаётся набор сеанса, а новый понадобится
            // следующему дозвону.
            tunnel.ServerAddresses = addresses.ToArray();
            PinServerNames();
            SaveServerCache();
        }

        await ReconcileAsync(token);
    }

    /// <summary>
    /// Адреса сервера, к которым можно открыть прямой путь: без недопустимых и не больше <see cref="MaxServerAddresses"/>,
    /// в порядке ответа DNS. Если годных больше предела, уже известные остаются в наборе: DNS с чередованием адресов
    /// иначе менял бы маршруты и фильтры при каждом разрешении.
    /// </summary>
    private uint[] UsableServerAddresses(TunnelFacts tunnel, string host, IReadOnlyList<uint> candidates)
    {
        if (candidates.Count == 0)
        {
            return [];
        }

        var serviceDns = ServiceDnsAddresses();
        var usable = new List<uint>();
        var dropped = new List<string>();
        foreach (var address in candidates.Distinct())
        {
            if (ServerAddressProblem(address, Facts.Primary, serviceDns) is { } reason)
            {
                dropped.Add($"{Ipv4.Format(address)} - {reason}");
            }
            else
            {
                usable.Add(address);
            }
        }

        // Имя с сотней адресов не должно занять журнал: хватает первых.
        var report = dropped.Count == 0 ? null
            : string.Join(", ", dropped.Take(MaxServerAddresses)) + (dropped.Count > MaxServerAddresses ? $" и ещё {dropped.Count - MaxServerAddresses}" : "");
        if (report is not null && report != tunnel.DroppedServerAddresses)
        {
            Journal("Предупреждение", $"«{tunnel.Name}»: у сервера {host} отброшены адреса {report}.");
        }

        tunnel.DroppedServerAddresses = report;
        if (usable.Count <= MaxServerAddresses)
        {
            return [.. usable];
        }

        var chosen = usable.Where(tunnel.ServerAddresses.Contains).Concat(usable).Distinct().Take(MaxServerAddresses).ToHashSet();
        return usable.Where(chosen.Contains).ToArray();
    }

    /// <summary>
    /// Почему к адресу сервера из DNS нельзя открыть прямой путь; null - можно. Проверка та же, что у узлов шлюза
    /// AnyConnect (<see cref="GatewayNodeAddressProblem"/>), но локальная сеть здесь допустима: домашний или офисный сервер,
    /// сам маршрутизатор и сервер, совмещённый с DNS внутренней сети, - обычные случаи (EnsureRoutes ведёт к ним без шлюза).
    /// Правило блокировки сервер тоже не закрывает: его назвал сам пользователь, и в политике сервер важнее правил.
    /// </summary>
    internal static string? ServerAddressProblem(uint address, AdapterCandidate? primary, IReadOnlyCollection<uint> serviceDns)
    {
        if (primary?.Addresses.Contains(address) == true)
        {
            return "адрес этого компьютера";
        }

        var local = SpecialRanges.Local.Contains(address)
            || (primary is not null && (primary.DefaultGateway == address || primary.OnLinkPrefixes.Any(p => p.Contains(address))));
        return GatewayNodeAddressProblem(address, null, RangeSet.Empty, local ? [] : serviceDns, []);
    }

    /// <summary>Сеанс туннеля есть, поднимается или ещё отпускается RAS: путь к серверу занят им.</summary>
    private bool HoldsServerPath(TunnelFacts tunnel) => tunnel.HasSession || tunnel.Dialing || IsReleasing(tunnel.ProfileId);

    /// <summary>
    /// Адреса самого сервера, к которым открыты маршрут, фильтры и политика. Пока сеанс есть - только адреса сеанса:
    /// ежечасное разрешение имени не открывает новых путей и не закрывает путь живого сеанса. Без сеанса - все известные,
    /// чтобы следующий дозвон мог взять любой.
    /// </summary>
    private IReadOnlyList<uint> OpenServerAddresses(TunnelFacts tunnel) =>
        tunnel.SessionServerAddresses.Count > 0 && HoldsServerPath(tunnel) ? tunnel.SessionServerAddresses : tunnel.ServerAddresses;

    /// <summary>
    /// Сужает адреса сеанса до того, с которым RAS установил соединение. Адрес, которого среди открытых нет, не
    /// принимается: сеанс шёл бы мимо защиты, а такой ответ RAS означает лишь, что адрес узнан неверно.
    /// </summary>
    private static bool NarrowToSessionEndpoint(TunnelFacts tunnel)
    {
        if (tunnel.SessionEndpoint is not { } endpoint || tunnel.SessionServerAddresses.Count < 2 || !tunnel.SessionServerAddresses.Contains(endpoint))
        {
            return false;
        }

        tunnel.SessionServerAddresses = [endpoint];
        return true;
    }

    /// <summary>
    /// Имена серверов в DNS-посреднике отвечают открытыми адресами: ответ с закрытым адресом увёл бы дозвон в фильтр.
    /// У двух подключений к одному имени закрепление общее, и дозвон важнее уже поднятого сеанса: имя спрашивает он.
    /// </summary>
    private void PinServerNames()
    {
        var named = Facts.Tunnels.Values
            .Where(t => OpenServerAddresses(t).Count > 0)
            .Select(t => (Tunnel: t, Host: TryParseServer(_settings.Profile(t.ProfileId), out var server) && !server.IsIpLiteral ? server.Host : null))
            .Where(t => t.Host is not null);
        foreach (var group in named.GroupBy(t => t.Host!, t => t.Tunnel, StringComparer.OrdinalIgnoreCase))
        {
            var dialing = group.Where(t => t.Dialing).ToList();
            _deps.DnsProxy.Pin(group.Key, (dialing.Count > 0 ? dialing : group.ToList()).SelectMany(OpenServerAddresses).Distinct().ToArray());
        }
    }

    /// <summary>
    /// Имя сервера начинающегося дозвона - ровно за его адресами: открытый адрес чужого сеанса к тому же имени мог бы
    /// закрыться вместе с тем сеансом.
    /// </summary>
    private void PinDialedServerName(TunnelFacts tunnel, ConnectionProfile profile)
    {
        if (tunnel.SessionServerAddresses.Count > 0 && TryParseServer(profile, out var server) && !server.IsIpLiteral)
        {
            _deps.DnsProxy.Pin(server.Host, tunnel.SessionServerAddresses);
        }
    }

    private bool ResolveDue(TunnelFacts tunnel)
    {
        var now = _deps.Time.GetUtcNow();
        if (tunnel.FailedDialsSinceResolve >= 3)
        {
            return true;
        }

        return tunnel.NextServerResolveAt != default
            ? now >= tunnel.NextServerResolveAt
            : tunnel.ServerAddresses.Count == 0 || now - tunnel.ServerResolvedUtc >= ServerResolveInterval;
    }

    private void CancelServerResolution(ServerResolution resolution)
    {
        _serverResolutions.Remove(resolution.Tunnel.ProfileId);
        resolution.Tunnel.ServerResolving = false;
        resolution.Stop.Cancel();
        // Токен живёт до выхода сетевой работы, даже если её реализация не успела заметить отмену.
        _ = resolution.Work.ContinueWith(_ => resolution.Stop.Dispose(), TaskScheduler.Default);
    }

    private void CancelServerResolutions()
    {
        foreach (var resolution in _serverResolutions.Values.ToList())
        {
            CancelServerResolution(resolution);
        }
    }

    private async Task StopServerResolutionsAsync()
    {
        CancelServerResolutions();
        await Task.WhenAll(_serverResolveTasks);
        _serverResolveTasks.Clear();
    }
}
