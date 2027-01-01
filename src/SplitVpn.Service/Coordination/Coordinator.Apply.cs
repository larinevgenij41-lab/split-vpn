using Microsoft.Extensions.Logging;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using SplitVpn.Core.Net;
using SplitVpn.Core.OpenConnect;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Windows.Dns;
using SplitVpn.Windows.Native;
using SplitVpn.Windows.Net;
using SplitVpn.Windows.Ras;

namespace SplitVpn.Service.Coordination;

public sealed partial class Coordinator
{
    private static readonly Ipv4Cidr[] HalfRoutes = [Ipv4Cidr.Parse("0.0.0.0/1"), Ipv4Cidr.Parse("128.0.0.0/1")];
    private static readonly uint[] FallbackUpstreams = [Ipv4.Parse("1.1.1.1"), Ipv4.Parse("8.8.8.8")];
    private static readonly TimeSpan ServerResolveInterval = TimeSpan.FromHours(1);

    /// <summary>Максимальная пауза между повторами сверки после неполного применения.</summary>
    private static readonly TimeSpan MaxPartialErrorDelay = TimeSpan.FromSeconds(60);

    /// <summary>Сколько внешних правок DNS адаптера за <see cref="ContestedDnsWindow"/> — уже борьба с другой программой.</summary>
    internal const int ContestedDnsChanges = 3;

    internal static readonly TimeSpan ContestedDnsWindow = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Когда замечены внешние правки DNS адаптера (в пределах <see cref="ContestedDnsWindow"/>): монотонные отметки
    /// <see cref="TimeProvider.GetTimestamp"/>, а не часы — перевод часов (или их скачок после сна) не растягивает и не
    /// сжимает окно, и учитывать эти отметки при сдвиге сроков не нужно.
    /// </summary>
    private readonly Dictionary<Guid, Queue<long>> _externalDnsChanges = [];

    /// <summary>Адаптеры, за DNS которых идёт борьба: до перезапуска службы внешние значения не запоминаются.</summary>
    private readonly HashSet<Guid> _contestedDns = [];

    /// <summary>Приводит систему к намерению пользователя. Каждый шаг идемпотентен.</summary>
    internal async Task ReconcileAsync(CancellationToken cancellationToken)
    {
        if (_emergency is not null)
        {
            // Экстренное отключение: «пустая» служба ничего не применяет — ни по команде, ни по сохранённой настройке.
            Facts.ReconcilePending = false;
            Facts.PolicyApplied = true;
            return;
        }

        CancelStaleCertificateProbes();
        ClearStaleRussianTargetWarning();
        var step = "подготовка";
        Facts.PolicyApplied = false;
        Facts.ReconcilePending = false;
        try
        {
            Facts.LastFullReconcile = _deps.Time.GetUtcNow();
            if (Facts.ForceProtection)
            {
                Facts.LastForcedReconcile = Facts.LastFullReconcile;
            }

            // При аварийном отключении настройки могут ещё не читаться. Владельцы сертификатов тогда неизвестны.
            if (_settingsReadError is null) { MaintainAnyConnect(); }
            if (_state.ProtectionSuspended)
            {
                CancelServerResolutions();
                ClearPartialError();
                Facts.PolicyApplied = true;
                return;
            }

            if (_state.Intent == Intent.Off)
            {
                step = "снятие защиты";
                await TeardownAsync(cancellationToken);
                Facts.PolicyApplied = true;
            }
            else
            {
                step = "применение";
                await ApplyAsync(cancellationToken);
            }

            ClearPartialError();
        }
        catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
        {
            // Ловится всё, кроме отмены при остановке службы: иначе неожиданная ошибка (разбор файла, NRE,
            // криптография) оставалась бы без текста в статусе, а сверка повторялась бы каждые 2 с.
            var expected = ex is NativeCallException or IOException or InvalidOperationException or UnauthorizedAccessException or System.Net.Sockets.SocketException;
            var message = expected
                ? $"Неполное применение: {step} — {ex.Message}"
                : $"Неполное применение: {step} — {ex.GetType().Name}: {ex.Message}";
            if (Facts.PartialError != message)
            {
                Journal("Ошибка", message);
            }

            if (!expected)
            {
                // Полный стек — только в журнал службы: в журнале событий он не нужен.
                _deps.Logger.LogError(ex, "Сверка: неожиданная ошибка на этапе «{Step}»", step);
            }

            Facts.PartialError = message;
            Facts.ForceProtection = true;
            SchedulePartialErrorRetry();
            if (ex is NativeCallException)
            {
                _deps.Wfp.Reopen();
            }
        }
        finally
        {
            ClearProgress();
        }
    }

    /// <summary>Остановка службы проходит насквозь: это не ошибка сверки.</summary>
    private static bool IsShutdown(Exception exception, CancellationToken cancellationToken) =>
        exception is OperationCanceledException && cancellationToken.IsCancellationRequested;

    private void ClearPartialError()
    {
        Facts.PartialError = null;
        Facts.PartialErrorDelay = TimeSpan.Zero;
        Facts.PartialErrorRetryAt = default;
    }

    /// <summary>Пауза до следующего повтора: 2, 4, 8 … 60 с. Считается от текущего времени.</summary>
    private void SchedulePartialErrorRetry()
    {
        var delay = Facts.PartialErrorDelay <= TimeSpan.Zero
            ? TimeSpan.FromSeconds(2)
            : TimeSpan.FromTicks(Math.Min(Facts.PartialErrorDelay.Ticks * 2, MaxPartialErrorDelay.Ticks));
        Facts.PartialErrorDelay = delay;
        Facts.PartialErrorRetryAt = _deps.Time.GetUtcNow() + delay;
    }

    /// <summary>
    /// Команда прервалась исключением вне сверки: всё проверяется заново, а сверка повторяется на ближайшем
    /// тике — без этого настройки остались бы записаны, а маршруты и фильтры не приведены к ним.
    /// </summary>
    internal void MarkInterruptedApply(string what, Exception exception, bool canceledByClient = false)
    {
        if (canceledByClient)
        {
            // Клиент отменил ожидание ответа: это не ошибка, но команда могла остановиться посреди применения —
            // полная сверка назначается на ближайший тик без записи «Ошибка» и без признака неполного применения.
            Facts.ForceProtection = true;
            Facts.ReconcilePending = true;
            return;
        }

        var message = $"Неполное применение: {what} — {exception.Message}";
        if (Facts.PartialError != message)
        {
            Journal("Ошибка", message);
        }

        Facts.PartialError = message;
        Facts.ForceProtection = true;
        Facts.PartialErrorRetryAt = _deps.Time.GetUtcNow();
    }

    private async Task ApplyAsync(CancellationToken cancellationToken)
    {
        // Сверка идёт в очереди актора: пока она длится, запросы интерфейса ждут. Долгие этапы видны в журнале.
        var timing = new ApplyTiming();
        // Сбой RAS (RasMan перезапускается или завис) не должен останавливать защиту, маршруты, DNS и туннели,
        // которым RAS не нужен (AnyConnect, SSH): иначе после смены сети защита не перестраивалась бы под новый
        // адаптер и весь трафик стоял бы заблокированным. Ошибка запоминается и уходит наружу в конце сверки.
        _rasConnectionsUnknown = false;
        _rasLeftoverNotHungUp.Clear();
        SetProgress("Подготовка подключений", 5);
        var rasFailure = await SyncTunnelsAsync(cancellationToken);
        timing.Mark("туннели");
        StartupProgress();

        // Подхват до построения политики: соединения, пережившие перезапуск службы, не дозваниваем заново.
        if (_state.Intent == Intent.Connected)
        {
            SetProgress("Подхват существующих VPN-сеансов", 10);
            try
            {
                var adoptFailure = await AdoptConnectionsAsync(cancellationToken);
                rasFailure ??= adoptFailure;
            }
            catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
            {
                // Свои соединения RAS сейчас неизвестны: дозвон туннелю без известного соединения дал бы второй
                // сеанс той же записи (ошибка 756). На этом проходе RAS-туннели не дозваниваются, остальное идёт.
                _rasConnectionsUnknown = true;
                _deps.Logger.LogWarning(ex, "Подхват соединений RAS не выполнен: дозвоны RAS отложены до следующей сверки");
                rasFailure ??= ExceptionDispatchInfo.Capture(ex);
            }

            timing.Mark("подхват");
            StartupProgress();
        }

        SetProgress("Проверка сетевых адаптеров", 15);
        RefreshInventory();
        timing.Mark("снимок сети");
        PreloadServerAddresses();
        RefreshTunnelDnsAddresses();
        SetProgress("Подготовка правил разделения трафика", 20);
        CompilePolicy();
        timing.Mark("политика");
        FlushDnsCacheBeforeFirstApply();
        SetProgress("Применение сетевой защиты (WFP)", 25);
        EnsureProtection();
        timing.Mark("WFP");
        StartupProgress();
        SetProgress("Применение маршрутов", 65);
        EnsureRoutes();
        CompletePins(applied: true);
        timing.Mark("маршруты");
        Facts.PolicyApplied = true;
        StartServerResolutions();
        EnsureConnectivityCheckPin();

        // Сбой DNS (список суффиксов, посредник, чужая программа на 53 порту) не должен мешать подключению:
        // ошибка запоминается, дозвоны идут, и только потом сверка сообщает о неполном применении.
        ExceptionDispatchInfo? dnsFailure = null;
        try
        {
            SetProgress("Настройка DNS", 85);
            EnsureDns();
        }
        catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
        {
            dnsFailure = ExceptionDispatchInfo.Capture(ex);
        }

        timing.Mark("DNS");
        // Полная сверка (фильтры, маршруты) выполнена — дальше только по изменениям.
        Facts.ForceProtection = false;
        if (_state.Intent == Intent.Connected)
        {
            SetProgress("Запуск и проверка VPN-подключений", 95);
            await PinConnectivityCheckBeforeDialAsync(cancellationToken);
            await EnsureDialsAsync(cancellationToken);
        }
        else
        {
            SetProgress("Завершение VPN-сеансов с сохранением защиты", 95);
            var sessions = Facts.Tunnels.Values.Where(t => t.HasSession).ToList();
            foreach (var tunnel in sessions)
            {
                try
                {
                    await HangUpAsync(tunnel, "отключение VPN с сохранением защиты", cancellationToken, refreshRoutes: false);
                }
                catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
                {
                    dnsFailure ??= ExceptionDispatchInfo.Capture(ex);
                    _deps.Logger.LogWarning(ex, "Ошибка отключения {Name}", tunnel.Name);
                }
            }

            try { await HangUpUntrackedAsync(cancellationToken); }
            finally { if (sessions.Count > 0) EnsureRoutesSafe(); }
        }

        timing.Mark("дозвоны");
        timing.ReportIfSlow(_deps.Logger, "Сверка заняла");
        (rasFailure ?? dnsFailure)?.Throw();
    }

    /// <summary>
    /// Перечисление своих соединений RAS на этом проходе сверки не удалось: какие сеансы живы, неизвестно, и
    /// RAS-туннели без известного соединения не дозваниваются до следующей сверки.
    /// </summary>
    private bool _rasConnectionsUnknown;

    /// <summary>
    /// Туннели, чей сеанс с прежними параметрами входа на этом проходе не разорван: запись ещё занята, и дозвон
    /// именно этого туннеля ждёт следующей сверки. Остальные RAS-туннели (свои соединения перечислены) поднимаются.
    /// </summary>
    private readonly HashSet<Guid> _rasLeftoverNotHungUp = [];

    /// <summary>
    /// Свои RAS-соединения, о которых служба не знает: дозвон закончился после «Отключить, сохранить защиту», а его
    /// разрыв не удался, или служба остановилась посреди дозвона. Без разрыва сеанс висел бы невидимо и держал
    /// место на сервере. Пробный дозвон «Проверить профиль» разрывает себя сам.
    /// </summary>
    private async Task HangUpUntrackedAsync(CancellationToken cancellationToken)
    {
        if (Facts.ProfileTestRunning)
        {
            return;
        }

        foreach (var own in _deps.Ras.FindOwnConnections())
        {
            if (IsReleasing(own))
            {
                // Разрыв уже вызван, RAS отпускает соединение в фоне: его итог придёт событием.
                continue;
            }

            try
            {
                // Запись помечается за своим туннелем: «Подключить» сразу после этого не дозвонится поверх остатка.
                var owner = Facts.Tunnels.Values.FirstOrDefault(t => string.Equals(t.EntryName, own.EntryName, StringComparison.OrdinalIgnoreCase));
                await HangUpConnectionAsync(own.Handle, new PendingRelease(owner?.ProfileId, own.EntryName, owner?.Name ?? own.EntryName, Tracked: false), cancellationToken);
                Journal("Сведения", $"Разорвано оставшееся соединение «{own.EntryName}»: VPN отключён с сохранением защиты.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "Оставшееся соединение {Entry} не разорвано", own.EntryName);
            }
        }
    }

    private static readonly TimeSpan SlowApply = TimeSpan.FromSeconds(1);

    /// <summary>Во время первой сверки при запуске — промежуточный снимок: интерфейс видит туннели и базу до её конца.</summary>
    private void StartupProgress()
    {
        if (!_started)
        {
            RefreshReadSnapshot();
        }
    }

    /// <summary>Длительность этапов сверки для журнала; этапы короче 100 мс не перечисляются.</summary>
    private sealed class ApplyTiming
    {
        private readonly System.Diagnostics.Stopwatch _watch = System.Diagnostics.Stopwatch.StartNew();
        private readonly List<string> _steps = [];
        private TimeSpan _last;

        public TimeSpan Total => _watch.Elapsed;

        public void Mark(string step)
        {
            var now = _watch.Elapsed;
            if (now - _last >= TimeSpan.FromMilliseconds(100))
            {
                _steps.Add($"{step} {(int)(now - _last).TotalMilliseconds}");
            }

            _last = now;
        }

        public override string ToString() => string.Join(", ", _steps);

        /// <summary>Пишет разбивку по этапам, если всё действие заняло дольше SlowApply.</summary>
        public void ReportIfSlow(ILogger logger, string action)
        {
            if (Total > SlowApply)
            {
                logger.LogWarning("{Action} {Total} мс: {Steps}", action, (int)Total.TotalMilliseconds, this);
            }
            else
            {
                logger.LogDebug("{Action} {Total} мс: {Steps}", action, (int)Total.TotalMilliseconds, this);
            }
        }
    }

    /// <summary>
    /// Приводит набор туннелей к списку активных профилей и чистит лишние записи телефонной книги. Возвращает сбой
    /// чистки записей (RAS недоступен): сверка продолжается и сообщает о нём в конце.
    /// </summary>
    private async Task<ExceptionDispatchInfo?> SyncTunnelsAsync(CancellationToken cancellationToken)
    {
        var profiles = ActiveProfiles;
        foreach (var stale in Facts.Tunnels.Values.Where(t => profiles.All(p => p.Id != t.ProfileId)).ToList())
        {
            // Подключение выключили или удалили: соединение нужно разорвать, иначе оно останется поднятым.
            // Запись туннеля удаляется только после разрыва: иначе сбой RasHangUp оставил бы живой туннель,
            // о котором служба больше ничего не знает. Поэтому здесь разрыв ждётся целиком, без фонового остатка
            // (HangUpConnectionAsync): отказ RAS вернул бы соединение уже удалённому туннелю.
            if (stale.Connection is null && IsReleasing(stale.ProfileId))
            {
                // Сеанс записи ещё отпускается в фоне после прежнего разрыва. Туннель удаляется после итога
                // (OnHangUpFinishedAsync назначает сверку): при отказе RAS сеанс вернётся ему и будет разорван здесь,
                // а не останется живым без владельца вместе с записью телефонной книги и ключом IPsec.
                continue;
            }

            try
            {
                if (stale.Connection is { } handle)
                {
                    await _deps.Ras.HangUpAsync(handle, cancellationToken);
                    stale.Connection = null;
                }

                StopAnyConnect(stale);
                StopSshTunnel(stale);
            }
            catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
            {
                Journal("Ошибка", $"Не удалось отключить «{stale.Name}»: {ex.Message}. Повтор на следующей сверке.");
                continue;
            }

            Facts.Tunnels.Remove(stale.ProfileId);
            // Отметка нечитаемого пароля принадлежит туннелю: если профиль включат снова, счёт начнётся заново.
            _passwordUnreadable.Remove(stale.ProfileId);
            Journal("Сведения", $"Подключение «{stale.Name}» больше не поднимается.");
        }

        ExceptionDispatchInfo? failure = null;
        foreach (var profile in profiles)
        {
            if (!Facts.Tunnels.TryGetValue(profile.Id, out var tunnel))
            {
                tunnel = new TunnelFacts(profile.Id, EntryNameFor(profile)) { NextDialAt = _deps.Time.GetUtcNow() };
                Facts.Tunnels[profile.Id] = tunnel;
            }

            tunnel.Name = profile.Name;
            tunnel.Role = profile.Role;
            tunnel.Protocol = profile.Protocol;
            tunnel.ServerPort = VpnProtocols.TryParseServer(profile.Server, profile.Protocol, out var server) ? server.Port : VpnProtocols.DefaultPort(profile.Protocol);
            await RetryRequiredReconnectAsync(tunnel, cancellationToken);
            failure ??= await RetryPendingHangUpAsync(tunnel, cancellationToken);
        }

        try
        {
            CleanupEntries();
        }
        catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
        {
            // Лишняя запись телефонной книги ничему не мешает до следующей сверки, а сбой RAS не должен
            // останавливать защиту, маршруты и DNS.
            _deps.Logger.LogWarning(ex, "Чистка записей телефонной книги не выполнена: повтор на следующей сверке");
            failure = ExceptionDispatchInfo.Capture(ex);
        }

        _deps.DnsProxy.RetainPins(profiles
            .Select(p => TryParseServer(p, out var server) && !server.IsIpLiteral ? server.Host : null)
            .OfType<string>());
        return failure;
    }

    /// <summary>Повтор разрыва соединения со старыми параметрами, который не удался при сохранении настроек.</summary>
    private async Task RetryRequiredReconnectAsync(TunnelFacts tunnel, CancellationToken cancellationToken)
    {
        if (!tunnel.ReconnectRequired)
        {
            return;
        }

        if (!tunnel.HasSession)
        {
            tunnel.ReconnectRequired = false;
            return;
        }

        try
        {
            await HangUpAsync(tunnel, "изменены параметры подключения", cancellationToken);
            tunnel.ReconnectRequired = false;
            tunnel.NextDialAt = _deps.Time.GetUtcNow();
        }
        catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
        {
            Journal("Ошибка", $"Не удалось разорвать соединение «{tunnel.Name}» со старыми параметрами: {ex.Message}. Повтор на следующей сверке.");
        }
    }

    /// <summary>Имя записи RAS: постоянное для профиля и уникальное среди подключений.</summary>
    internal static string EntryNameFor(ConnectionProfile profile) => EntryNameFor(profile.Id);

    private static string EntryNameFor(Guid profileId) => ServicePaths.EntryName + " " + profileId.ToString("N")[..8];

    /// <summary>Удаляет записи телефонной книги, которым больше не соответствует ни один профиль.</summary>
    private void CleanupEntries()
    {
        var wanted = Facts.Tunnels.Values.Select(t => t.EntryName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var busy = _deps.Ras.FindOwnConnections().Select(c => c.EntryName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in _deps.Ras.EntryNames().Where(e => !wanted.Contains(e) && !busy.Contains(e)))
        {
            _deps.Ras.DeleteEntry(entry);
            _deps.Logger.LogInformation("Удалена запись телефонной книги {Entry}", entry);
        }
    }

    private async Task TeardownAsync(CancellationToken cancellationToken)
    {
        CancelServerResolutions();
        var timing = new ApplyTiming();
        SetProgress("Проверка сети перед отключением", 5);
        // Сбой одного шага не останавливает остальные: пользователь выключил VPN, и защита (фильтры WFP,
        // DNS через посредника) должна быть снята, даже если RAS не отпустил соединение или маршрут не удалился.
        // Иначе намерение «выключено», а интернета нет до следующей попытки. Первый сбой уходит наружу в конце:
        // сверка запомнит его и повторит отключение.
        ExceptionDispatchInfo? failure = null;
        void Step(string what, Action action)
        {
            try
            {
                action();
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "Отключение: шаг «{Step}» не выполнен, остальные продолжаются", what);
                failure ??= ExceptionDispatchInfo.Capture(ex);
            }
        }

        Step("снимок сети", RefreshInventory);
        timing.Mark("снимок сети");
        SetProgress("Завершение VPN-сеансов", 15);
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.HasSession).ToList())
        {
            try
            {
                // Снятие защиты ждёт разрыва целиком: маршруты, DNS и фильтры снимаются, только когда сеансов нет.
                // Цикл по своим соединениям ниже тоже дождался бы разрыва, но только если перечисление удалось и не идёт
                // «Проверить профиль»: без флага сбой перечисления снял бы защиту при живом сеансе.
                await HangUpAsync(tunnel, "отключение VPN", cancellationToken, waitForRelease: true);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "Отключение: соединение {Name} не разорвано", tunnel.Name);
                failure ??= ExceptionDispatchInfo.Capture(ex);
            }
        }

        // Пробный дозвон «Проверить профиль» идёт как раз при снятой защите и тоже виден среди своих
        // соединений: сверка не должна обрывать его на полпути — он разорвёт себя сам.
        // Сбой перечисления не должен оставлять маршруты, DNS и фильтры: это уже не «разрыв одного соединения».
        IReadOnlyList<RasActiveConnection> owned = [];
        if (!Facts.ProfileTestRunning)
        {
            Step("перечисление RAS-соединений", () => owned = _deps.Ras.FindOwnConnections());
        }

        foreach (var own in owned)
        {
            try
            {
                // Сюда попадают и соединения, которые RAS ещё отпускает после разрыва в фоне (IsReleasing): снятие
                // защиты дожидается и их - повторный RasHangUp разрываемого соединения не ошибка.
                await _deps.Ras.HangUpAsync(own.Handle, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "Отключение: соединение {Entry} не разорвано", own.EntryName);
                failure ??= ExceptionDispatchInfo.Capture(ex);
            }
        }

        timing.Mark("разрыв соединений");
        SetProgress("Удаление VPN-маршрутов", 40);
        if (Facts.AppliedRoutes.Length > 0 || Facts.ForceProtection)
        {
            Step("снятие маршрутов", () =>
            {
                ThrowOnRouteFailure(_deps.Routes.Reconcile([],
                    (done, total) => ReportItems("Удаление VPN-маршрутов", done, total)), "снятие маршрутов");
                Facts.AppliedRoutes = "";
            });
        }

        timing.Mark("маршруты");
        SetProgress("Восстановление обычного DNS", 65);
        Step("восстановление DNS", RestoreAllDns);
        timing.Mark("DNS");
        SetProgress("Снятие сетевой защиты (WFP)", 75);
        if (Facts.AppliedFilters.Count > 0 || Facts.ForceProtection)
        {
            Step("снятие фильтров WFP", () =>
            {
                _deps.Wfp.RemoveAll((done, total) => ReportFilterItems("Удаление фильтров защиты", done, total));
                Facts.AppliedFilters.Clear();
            });
        }

        timing.Mark("WFP");
        SetProgress("Завершение восстановления сети", 95);
        ClearPins();
        DiscardPinFile();
        // Сбой сброса кеша DNS не оставляет записи телефонной книги с ключами IPsec: он не мешает их удалению и
        // возвращается сверке в конце. ForceProtection тогда остаётся, и повтор снятия сбросит кеш снова.
        var flushFailure = SetProxyConfiguration(new DnsProxyConfiguration { Mode = DnsProxyMode.Offline });

        // Записи телефонной книги живут только пока служба держит подключения: с ними уходят и ключи IPsec.
        // После сбоя соединение могло остаться: запись занята, её удалит повтор отключения.
        if (failure is null && !Facts.ProfileTestRunning && Facts.Tunnels.Values.All(t => !t.Dialing))
        {
            Step("удаление записей телефонной книги", () =>
            {
                foreach (var entry in _deps.Ras.EntryNames())
                {
                    _deps.Ras.DeleteEntry(entry);
                }

                foreach (var tunnel in Facts.Tunnels.Values)
                {
                    tunnel.AppliedEntryServer = null;
                }
            });
        }

        timing.Mark("посредник и записи RAS");
        timing.ReportIfSlow(_deps.Logger, "Снятие защиты заняло");
        failure ??= flushFailure;
        failure?.Throw();
        Facts.ForceProtection = false;
    }

    /// <summary>
    /// Сколько закреплённый адаптер, который есть в системе, но не подключён к сети, считается «ещё подключающимся».
    /// Wi-Fi после запуска Windows и после сброса драйвера подключается за секунды, в худшем случае за минуту-полторы.
    /// </summary>
    internal static readonly TimeSpan PinnedOfflineGrace = TimeSpan.FromMinutes(2);

    private void RefreshInventory()
    {
        var snapshot = _deps.Inventory.Capture();
        RefreshTunnelAdapters(snapshot);
        var profiles = ActiveProfiles;
        var anchorProfile = _settings.PrimaryProfile ?? (profiles.Count > 0 ? profiles[0] : null);
        var pinned = anchorProfile?.PrimaryAdapter == AdapterSelection.Pinned ? anchorProfile.PinnedInterfaceGuid : null;
        var tunnelLuids = TunnelLuids();
        var result = PrimaryAdapterSelector.Select(
            snapshot.Adapters.Where(a => !tunnelLuids.Contains(a.Luid) && !IsTrusted(a)).ToList(),
            pinned,
            anchorProfile?.AllowFallbackWhenPinnedMissing ?? false,
            anchorProfile?.PinnedAdapterDescription);
        var pinnedMissing = result.Status == PrimaryAdapterStatus.PinnedMissing;
        // Адаптер на месте, но не подключён к сети: Wi-Fi ещё подключается после запуска Windows или переподключается.
        // Это не «не найден»: выбирать адаптер заново не нужно, VPN поднимется сам, когда сеть появится.
        var present = pinnedMissing ? snapshot.Adapters.FirstOrDefault(a => a.InterfaceGuid == pinned) : null;
        var now = _deps.Time.GetUtcNow();
        Facts.PinnedAdapterOfflineSinceUtc = present is null ? null : Facts.PinnedAdapterOfflineSinceUtc ?? now;
        // Ожидание не бессрочное: адаптер, который не подключается дольше срока, выключен или без кабеля, и человеку
        // нужна та же подсказка, что и для пропавшего, - выбрать другой адаптер или разрешить переход.
        var offline = present is not null && now - Facts.PinnedAdapterOfflineSinceUtc!.Value < PinnedOfflineGrace ? present : null;
        if (pinnedMissing && offline is not null)
        {
            if (!Facts.PinnedAdapterMissing)
            {
                Journal("Сведения", $"Закреплённый основной адаптер «{offline.Name}» не подключён к сети (так бывает при запуске Windows и переподключении Wi-Fi): VPN поднимется, когда он подключится, до этого трафик заблокирован.");
            }
        }
        else if (pinnedMissing)
        {
            // Пишется и при запуске службы, когда адаптера не было с самого начала: смены адаптера тогда нет.
            // Один раз на каждое из двух состояний: адаптер был на месте и исчез - это уже другая причина.
            var reported = present is null ? PinnedMissingReport.Gone : PinnedMissingReport.Disconnected;
            if (Facts.PinnedMissingReported != reported)
            {
                Facts.PinnedMissingReported = reported;
                var available = snapshot.Adapters.Where(a => !tunnelLuids.Contains(a.Luid) && !IsTrusted(a) && PrimaryAdapterSelector.CanBePrimary(a)).Select(a => $"«{a.Name}»").ToList();
                Journal("Ошибка", (present is null
                        ? "Закреплённый основной адаптер не найден (например, после сброса сети Windows): VPN не поднимается, трафик заблокирован."
                        : string.Create(CultureInfo.InvariantCulture, $"Закреплённый основной адаптер «{present.Name}» не подключён к сети дольше {PinnedOfflineGrace.TotalMinutes:F0} мин (выключен или без кабеля): VPN не поднимается, трафик заблокирован."))
                    + (available.Count > 0 ? $" Доступны: {string.Join(", ", available)} - выберите адаптер заново в настройках подключения." : ""));
            }
        }
        else if (result.Adapter?.Luid != Facts.Primary?.Luid)
        {
            Journal("Сведения", result.Adapter is null
                ? "Основной адаптер недоступен: трафик заблокирован до появления сети."
                : $"Основной адаптер: {result.Adapter.Name}.");
        }

        if (!pinnedMissing || offline is not null)
        {
            Facts.PinnedMissingReported = PinnedMissingReport.None;
        }

        Facts.PinnedAdapterOffline = offline?.Name;
        Facts.PinnedAdapterDisconnected = offline is null ? present?.Name : null;

        Facts.PinnedAdapterMissing = pinnedMissing;
        if (anchorProfile is not null && pinned is not null && result.Adapter is { } chosen
            && result.Status is PrimaryAdapterStatus.Selected or PrimaryAdapterStatus.PinnedRebound)
        {
            RememberPinnedAdapter(anchorProfile, chosen, result.Status == PrimaryAdapterStatus.PinnedRebound);
        }

        NotePrimaryForWifiSettle(result.Adapter);
        Facts.Primary = result.Adapter;
        Facts.NetworkFingerprint = Fingerprint(snapshot);
        // Публичные сети, которые не считаются локальными: у недоверенного адаптера любая, у распознанной виртуальной сети -
        // вне диапазонов поставщика. Зарезервированные диапазоны предупреждения не дают.
        Facts.Conflicts = PolicyCompiler.SelectOnLinkPrefixes(snapshot.Adapters.Where(a => a.IsUp && !tunnelLuids.Contains(a.Luid)), EffectiveTrustOf,
                a => RoutesOf(snapshot, a))
            .Untrusted.Where(c => PolicyCompiler.IsPublicOnLink(c.Prefix))
            .Select(c => (c.Adapter.Name, c.Prefix, c.Adapter.IsOverlay)).ToList();
        RememberTrustedPrefixes(snapshot, tunnelLuids);
        _snapshot = snapshot;
    }

    /// <summary>
    /// Закрепление переживает сброс сети Windows: служба запоминает описание драйвера закреплённого адаптера,
    /// а если GUID сменился, переносит закрепление на найденный по описанию адаптер. Запоминается и переносится
    /// у всех профилей, закреплённых за тем же адаптером, одной записью: опорным может стать любой из них. Настройки
    /// пишутся, только когда что-то изменилось, то есть один раз после закрепления и один раз после смены GUID;
    /// неудавшаяся запись не повторяется, пока не изменятся настройки или адаптер.
    /// </summary>
    private void RememberPinnedAdapter(ConnectionProfile profile, AdapterCandidate adapter, bool rebound)
    {
        if (string.IsNullOrWhiteSpace(adapter.Description) || profile.PinnedInterfaceGuid is not { } pinned)
        {
            return;
        }

        bool Stale(ConnectionProfile p) =>
            p.PrimaryAdapter == AdapterSelection.Pinned && p.PinnedInterfaceGuid == pinned
            && (rebound || !string.Equals(p.PinnedAdapterDescription, adapter.Description, StringComparison.Ordinal));

        var stale = _settings.Profiles.Where(Stale).ToList();
        if (stale.Count == 0)
        {
            return;
        }

        var attempt = (_settings, adapter.InterfaceGuid, adapter.Description);
        if (_failedPinnedAdapterSave == attempt && _deps.Time.GetUtcNow() < _retryPinnedSaveAt)
        {
            return;
        }

        var settings = _settings with
        {
            Profiles = _settings.Profiles
                .Select(p => Stale(p) ? p with { PinnedInterfaceGuid = adapter.InterfaceGuid, PinnedAdapterDescription = adapter.Description } : p)
                .ToList(),
        };
        try
        {
            _deps.Stores.SaveSettings(settings);
            _settings = settings;
            _failedPinnedAdapterSave = null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Запись не удалась: адаптер всё равно выбран на эту сверку. Повтор через минуту либо при изменении настроек или адаптера: постоянный сбой диска иначе писал бы предупреждение раз в несколько секунд.
            _failedPinnedAdapterSave = attempt;
            _retryPinnedSaveAt = _deps.Time.GetUtcNow() + TimeSpan.FromMinutes(1);
            _deps.Logger.LogWarning(ex, "Не удалось запомнить закреплённый адаптер «{Name}»", adapter.Name);
            return;
        }

        if (rebound)
        {
            Journal("Предупреждение", $"«{string.Join("», «", stale.Select(p => p.Name))}»: закреплённый адаптер сменил идентификатор (обычно после сброса сети Windows); закрепление перенесено на «{adapter.Name}» ({adapter.Description}).");
        }
    }

    /// <summary>Настройки и адаптер, для которых запись закреплённого адаптера не удалась.</summary>
    private DateTimeOffset _retryPinnedSaveAt;
    private (AppSettings Settings, Guid Adapter, string Description)? _failedPinnedAdapterSave;

    /// <summary>
    /// Интерфейсы туннелей по новому снимку. Исчезнувший интерфейс сбрасывается, а не остаётся из прежнего
    /// снимка: на него нельзя ставить маршруты, а RAS-туннель без интерфейса переподключается (см.
    /// <see cref="AdapterMissingTimeout"/>). Не найденный сразу после дозвона интерфейс ищется снова при каждой сверке.
    /// </summary>
    private void RefreshTunnelAdapters(NetSnapshot snapshot)
    {
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.Adapter is not null))
        {
            var current = snapshot.Adapters.FirstOrDefault(a => a.Luid == tunnel.Adapter!.Luid);
            if (current is null && tunnel.IsUp)
            {
                _deps.Logger.LogWarning("Туннель {Name}: интерфейс LUID {Luid} исчез из системы", tunnel.Name, tunnel.Adapter!.Luid);
            }

            tunnel.Adapter = current;
        }

        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.Adapter is null))
        {
            if (tunnel.AnyConnect is { Established: true } link)
            {
                // Адаптер Wintun мог не попасть в снимок в момент события Established: ищем его по LUID сеанса.
                tunnel.Adapter = snapshot.Adapters.FirstOrDefault(a => a.Luid == link.Luid);
            }
            else if (tunnel.Ssh is { Ready: true } engine)
            {
                // Адаптер движка SSH ищется так же: по LUID, который назвал процесс.
                tunnel.Adapter = snapshot.Adapters.FirstOrDefault(a => a.Luid == engine.Luid);
            }
            else if (tunnel.Connection is { } handle)
            {
                // Интерфейс PPP мог не попасть в снимок сразу после дозвона.
                tunnel.Adapter = FindRasAdapter(tunnel, handle, snapshot);
                if (tunnel.Adapter is { } found)
                {
                    _deps.Logger.LogInformation("Туннель {Name}: интерфейс {Interface} LUID {Luid} найден после дозвона", tunnel.Name, found.Name, found.Luid);
                }
            }
        }
    }

    private AdapterCandidate? FindRasAdapter(TunnelFacts tunnel, RasConnectionHandle handle, NetSnapshot snapshot)
    {
        try
        {
            return FindRasAdapter(tunnel, _deps.Ras.GetProjection(handle).ClientAddress, snapshot);
        }
        catch (NativeCallException ex)
        {
            // Соединение уже разорвано: обрыв заметит проверка соединений.
            _deps.Logger.LogDebug(ex, "Туннель {Name}: адрес соединения RAS не получен", tunnel.Name);
            return null;
        }
    }

    /// <summary>
    /// Интерфейс RAS-соединения по выданному ему адресу. Интерфейсы других туннелей не рассматриваются.
    /// Два разных сервера могут выдать одинаковый адрес: тогда интерфейс узнаётся по имени — Windows называет
    /// интерфейс PPP именем записи телефонной книги. Не удалось отличить — интерфейс не выбирается, чтобы
    /// маршруты и разрешения двух туннелей не легли на один интерфейс. Аппаратный интерфейс (Wi-Fi, Ethernet)
    /// с тем же адресом туннелем не считается: иначе разрешение туннеля открыло бы весь трафик через него.
    /// </summary>
    private AdapterCandidate? FindRasAdapter(TunnelFacts tunnel, uint clientAddress, NetSnapshot snapshot)
    {
        if (clientAddress == 0)
        {
            return null;
        }

        var taken = Facts.Tunnels.Values.Where(t => t != tunnel).Select(t => t.Adapter?.Luid).OfType<ulong>().ToHashSet();
        var candidates = snapshot.Adapters
            .Where(a => a.IsUp && a.Addresses.Contains(clientAddress) && !taken.Contains(a.Luid) && CanBeRasInterface(a))
            .ToList();
        if (candidates.Count <= 1)
        {
            return candidates.FirstOrDefault();
        }

        var named = candidates.Where(a => string.Equals(a.Name, tunnel.EntryName, StringComparison.OrdinalIgnoreCase)).ToList();
        if (named.Count == 1)
        {
            return named[0];
        }

        _deps.Logger.LogWarning("Туннель {Name}: адрес {Address} есть у нескольких интерфейсов ({Interfaces}), интерфейс не выбран",
            tunnel.Name, Ipv4.Format(clientAddress), string.Join(", ", candidates.Select(a => string.Create(CultureInfo.InvariantCulture, $"{a.Name} LUID {a.Luid}"))));
        return null;
    }

    /// <summary>Тип интерфейса PPP (IANA): такие Windows создаёт для соединений SSTP, L2TP, PPTP и IKEv2.</summary>
    private const uint PppInterfaceType = 23;

    /// <summary>Тип PPP отличает интерфейс подключения от стороннего виртуального адаптера с тем же IP.</summary>
    private static bool CanBeRasInterface(AdapterCandidate adapter) => adapter.IfType == PppInterfaceType;

    private NetSnapshot? _snapshot;

    /// <summary>
    /// Последние сети доверенных адаптеров. Пока адаптер есть в системе, его сеть считается локальной,
    /// даже если он на время потерял адрес: иначе политика и фильтры перестраивались бы при каждом
    /// переподключении Radmin VPN, а его адреса на это время уходили бы по общим правилам.
    /// </summary>
    private readonly Dictionary<ulong, IReadOnlyList<Ipv4Cidr>> _trustedPrefixes = [];

    private bool IsTrusted(AdapterCandidate adapter) => TrustOf(adapter) != AdapterTrust.None;

    /// <summary>
    /// Уровень доверия адаптеру: список «Доверенные адаптеры» - ко всем его сетям и маршрутам, распознанная виртуальная сеть
    /// при включённом «Виртуальные сети» - только к частным сетям и диапазонам поставщика.
    /// </summary>
    private AdapterTrust TrustOf(AdapterCandidate adapter) =>
        _settings.TrustedAdapters.Contains(adapter.InterfaceGuid) ? AdapterTrust.Explicit
        : _settings.TrustOverlayAdapters && adapter.IsOverlay ? AdapterTrust.Overlay
        : AdapterTrust.None;

    /// <summary>
    /// Собственные маршруты адаптера из снимка таблицы маршрутов (назначения через его интерфейс). Маршруты самой
    /// службы (метрика <see cref="RouteOps.MarkerMetric"/>) не в счёт: они строятся по политике, и широкий маршрут
    /// «напрямую» через доверенный адаптер иначе сам стал бы его «сетью» - локальной поверх правил пользователя, включая
    /// «Блокировать», - а политика менялась бы при каждой сверке вслед за своими же маршрутами.
    /// </summary>
    private static IEnumerable<Ipv4Cidr> RoutesOf(NetSnapshot? snapshot, AdapterCandidate adapter) =>
        (snapshot?.RoutesV4 ?? []).Where(r => r.InterfaceLuid == adapter.Luid && r.RouteMetric != RouteOps.MarkerMetric).Select(r => r.Destination);

    /// <summary>
    /// Уровень доверия с учётом роли адаптера: основной адаптер не доверенный, даже если он в списке. Через него идёт
    /// «напрямую», и доверие к нему вывело бы из VPN публичную сеть любой точки доступа, к которой он подключился, и
    /// маршруты, присланные её DHCP (option 121). Разрешение защиты для доверенного адаптера основному тоже не даётся
    /// (<see cref="TrustedAdapters"/>).
    /// </summary>
    private AdapterTrust EffectiveTrustOf(AdapterCandidate adapter) =>
        adapter.Luid == Facts.Primary?.Luid ? AdapterTrust.None : TrustOf(adapter);

    private List<AdapterCandidate> TrustedAdapters()
    {
        var tunnelLuids = TunnelLuids();
        return (_snapshot?.Adapters ?? []).Where(a => !tunnelLuids.Contains(a.Luid) && a.Luid != Facts.Primary?.Luid && IsTrusted(a)).ToList();
    }

    private void RememberTrustedPrefixes(NetSnapshot snapshot, HashSet<ulong> tunnelLuids)
    {
        // Основной адаптер не доверенный (EffectiveTrustOf): его запомненные сети забываются, пока он основной.
        var trusted = snapshot.Adapters.Where(a => !tunnelLuids.Contains(a.Luid) && a.Luid != Facts.Primary?.Luid && IsTrusted(a)).ToList();
        foreach (var luid in _trustedPrefixes.Keys.Where(l => !trusted.Exists(a => a.Luid == l)).ToList())
        {
            _trustedPrefixes.Remove(luid);
        }

        foreach (var adapter in trusted.Where(a => a.IsUp && a.OnLinkPrefixes.Count > 0))
        {
            // Запоминаются только сети, локальные по уровню доверия: публичная сеть виртуальной сети вне диапазонов
            // поставщика локальной не становится и через память.
            _trustedPrefixes[adapter.Luid] = PolicyCompiler.TrustedNetworks(adapter, TrustOf(adapter), RoutesOf(snapshot, adapter));
        }
    }

    private HashSet<ulong> TunnelLuids() =>
        Facts.Tunnels.Values.Select(t => t.Adapter?.Luid).OfType<ulong>().ToHashSet();

    private readonly PolicyCompilationCache _policyCache = new();
    private readonly FilterPlanCache _filterPlanCache = new();

    private void CompilePolicy()
    {
        PromotePins();
        RefreshGatewayDns();
        // Неразобранные правила и адреса DNS пропускаются: о них — запись в журнале и предупреждение в состоянии.
        ReportSkippedSettings();
        var (rules, _) = ParsedRules();
        try
        {
            Facts.Policy = _policyCache.Compile(BuildPolicyInput(rules));
        }
        catch (PolicyIntegrityException ex)
        {
            _deps.Logger.LogError("Сборка политики: {Details}", ex.Details);
            throw;
        }

        // Отклонённые закрепления уходят из реестра, ожидающие их ответы DNS получают отказ; о причине - предупреждение и
        // одна запись в журнал на пару «правило, причина» (без адресов и запрошенных имён).
        DropRejectedPins(Facts.Policy);
    }

    private PolicyInput BuildPolicyInput(IReadOnlyList<UserRule> rules) => new()
    {
        DefaultTarget = NetworkDefault,
        GeoTarget = _geo.HasBase ? _settings.GeoTarget : NetworkDefault,
        Geo = _geo.ActiveSet,
        BypassTarget = BypassTarget,
        Bypass = BypassForPolicy(),
        Rules = rules,
        Groups = ResolveGroups(),
        OnLinePrefixes = OnLinkPrefixes(),
        AdapterGateways = SelectOnLink().Gateways.Select(g => g.Address).Distinct().ToList(),
        ServerAddresses = AllServerAddresses(),
        ServiceDnsAddresses = ServiceDnsAddresses(),
        ServerNetworks = GatewayNetworks(),
        TunnelHosts = TunnelHosts(),
        PinnedHosts = PinnedHostsForPolicy(),
    };

    private List<uint> AllServerAddresses() =>
        Facts.Tunnels.Values.SelectMany(ServerAddressesOf).Distinct().ToList();

    /// <summary>
    /// Адреса сервера, открытые туннелю: открытые адреса самого сервера и узлы шлюза AnyConnect, на которые помощника
    /// перенаправили в сеансе.
    /// </summary>
    private IEnumerable<uint> ServerAddressesOf(TunnelFacts tunnel) =>
        OpenServerAddresses(tunnel)
            .Concat(tunnel.AnyConnect is { } link ? link.ResolvedAddresses : [])
            .Distinct();

    /// <summary>Разбор адреса сервера профиля: у AnyConnect это адрес шлюза (https-ссылка, хост/группа).</summary>
    private static bool TryParseServer(ConnectionProfile? profile, out ServerAddress server)
    {
        // У AnyConnect свой вид адреса шлюза, у «VPN поверх SSH» - свой порт по умолчанию.
        if (profile?.Protocol is VpnProtocol.AnyConnect or VpnProtocol.SshVpn or VpnProtocol.WireGuard)
        {
            return VpnProtocols.TryParseServer(profile.Server, profile.Protocol, out server);
        }

        return ServerAddress.TryParse(profile?.Server, out server);
    }

    /// <summary>
    /// Сети адаптеров, которые считаются локальными: частные - у любого адаптера, публичные - только у доверенного
    /// (<see cref="PolicyCompiler.SelectOnLinkPrefixes"/>); от недоверенного с публичной сетью - лишь его маршрутизатор.
    /// </summary>
    private List<Ipv4Cidr> OnLinkPrefixes() =>
        SelectOnLink().Local
            .Concat(_trustedPrefixes.Values.SelectMany(p => p))
            .Where(p => p.PrefixLength >= PolicyCompiler.MinOnLinkPrefix)
            .Distinct()
            .ToList();

    private OnLinkSelection SelectOnLink()
    {
        var tunnelLuids = TunnelLuids();
        var snapshot = _snapshot;
        return PolicyCompiler.SelectOnLinkPrefixes(
            (snapshot?.Adapters ?? []).Where(a => a.IsUp && !tunnelLuids.Contains(a.Luid)), EffectiveTrustOf, a => RoutesOf(snapshot, a));
    }

    /// <summary>
    /// Счётчики RAS 32-битные и после 4 ГБ начинаются с нуля. Пока сеанс тот же (прежние счётчики не сброшены),
    /// переход через ноль добавляет 4 ГБ: иначе трафик и скорость на главной странице прыгали бы вниз.
    /// </summary>
    internal static RasStatistics? ExtendCounters(RasStatistics? previous, RasStatistics? raw)
    {
        if (previous is null || raw is null)
        {
            return raw ?? previous;
        }

        return raw with { BytesSent = Extend(previous.BytesSent, raw.BytesSent), BytesReceived = Extend(previous.BytesReceived, raw.BytesReceived) };

        static ulong Extend(ulong previous, ulong raw)
        {
            const ulong Wrap = 1UL << 32;
            if (raw >= Wrap)
            {
                return raw;
            }

            var value = (previous & ~(Wrap - 1)) | raw;
            return value < previous ? value + Wrap : value;
        }
    }

    /// <summary>Исходный DNS основного адаптера (до нашего loopback) и DNS локальной сети.</summary>
    private List<uint> ServiceDnsAddresses()
    {
        var result = new List<uint>();
        if (Facts.Primary is { } primary)
        {
            var backup = _deps.DnsBackups.Load().GetValueOrDefault(primary.InterfaceGuid);
            var configured = ParseAddresses(backup?.NameServerV4 ?? "");
            if (backup is null)
            {
                // Адаптер стал основным впервые: копии его DNS ещё нет (её сделает настройка DNS позже в этой же сверке),
                // и DNS, заданный на нём вручную, иначе не попал бы в разрешение защиты до следующей полной сверки.
                // Собственный адрес адаптера в списке - тоже посредник (см. ProxyNameServersFor), а не сервер DNS.
                configured = primary.DnsServers.Where(a => a >> 24 != 127 && !primary.Addresses.Contains(a)).ToList();
            }

            result.AddRange(configured.Count > 0 ? configured : _deps.Inventory.DhcpDnsServers(primary.InterfaceGuid));
        }

        if (Ipv4.TryParse(_settings.LocalDnsServer, out var local))
        {
            result.Add(local);
        }

        return result.Distinct().ToList();
    }

    private ProtectionInputs ProtectionInputs() => new()
    {
        Policy = Facts.Policy!,
        LocalAccess = _settings.LocalAccess,
        BlockForwarding = _settings.BlockForwarding,
        OutageMode = _settings.OutageMode,
        Intent = _state.Intent,
        PrimaryLuid = Facts.Primary?.Luid,
        Tunnels = TunnelInputs(),
        ServiceDnsAddresses = ServiceDnsAddresses(),
        ServiceExecutablePath = _deps.ServiceExecutablePath,
        SshEngineExecutablePath = Facts.Tunnels.Values.Any(t => t.Protocol is VpnProtocol.SshVpn or VpnProtocol.WireGuard) ? _deps.SshTunnel.EnginePath ?? "" : "",
        OnLinkPrefixes = OnLinkPrefixes(),
        AdapterGateways = SelectOnLink().Gateways,
        TrustedAdapters = TrustedAdapters().Select(a => new TrustedAdapterInput(a.Luid, a.Name)
        {
            // Запомненные сети: адаптер, на время потерявший адрес, сохраняет разрешение к своей сети.
            Prefixes = _trustedPrefixes.GetValueOrDefault(a.Luid) ?? PolicyCompiler.TrustedNetworks(a, TrustOf(a), RoutesOf(_snapshot, a)),
            // Сети IPv6 - только у адаптера из списка «Доверенные адаптеры»: доверие к виртуальной сети по описанию на
            // её публичный IPv6 не распространяется.
            PrefixesV6 = TrustOf(a) == AdapterTrust.Explicit ? a.OnLinkPrefixesV6 : [],
        }).ToList(),
        RevocationEndpoints = RevocationEndpoints(),
        ConnectivityCheckEndpoints = ConnectivityCheckEndpoints(),
        ServiceFetchEndpoints = ServiceFetchEndpoints(),
    };

    /// <summary>Туннели для плана фильтров: активные подключения и группы-заполнители.</summary>
    private List<TunnelInput> TunnelInputs()
    {
        var carriers = DefaultCarriers;
        var inputs = Facts.Tunnels.Values.Select(tunnel => new TunnelInput
        {
            Id = tunnel.ProfileId,
            Name = tunnel.Name,
            Luid = tunnel.Luid,
            ServerAddresses = ServerAddressesOf(tunnel).ToList(),
            ServerPort = tunnel.ServerPort,
            GatewayTcpPorts = tunnel.AnyConnect is { } tcp ? [.. tcp.GatewayTcpPorts] : [],
            GatewayUdpPorts = tunnel.AnyConnect is { } udp ? [.. udp.GatewayUdpPorts] : [],
            Protocol = tunnel.Protocol,
            ServesDefault = carriers.Contains(tunnel.ProfileId),
            Paused = tunnel.Paused,
            DnsAddresses = TunnelDnsRoute(tunnel)?.Servers.Select(s => Ipv4.ToUInt(s.Address)).ToList() ?? [],
            EngineServerAddress = SshEngineServer(tunnel),
        }).ToList();

        // Группа попадает в план как всегда не поднятый туннель: назначенные ей адреса остаются за её
        // идентификатором только тогда, когда ни один участник не доступен.
        inputs.AddRange(_settings.Groups.Select(group => new TunnelInput
        {
            Id = group.Id,
            Name = group.Name,
            Luid = null,
            ServesDefault = NetworkDefault.IsGroup(out var id) && id == group.Id,
            Paused = AllPaused(group.Members),
        }));
        return inputs;
    }

    /// <summary>
    /// Адрес, на который настроен (или будет настроен при запуске) процесс движка «VPN поверх SSH»: идущий сеанс
    /// держит свой адрес, а до запуска берётся адрес очередной попытки подключения. Фильтр защиты
    /// открывает движку только его, поэтому фильтр и настройки движка не должны расходиться.
    /// </summary>
    private static uint? SshEngineServer(TunnelFacts tunnel) =>
        tunnel.Protocol is not (VpnProtocol.SshVpn or VpnProtocol.WireGuard) ? null
        : tunnel.Ssh is { } link ? link.ServerAddress
        : tunnel.ServerAddresses.Count > 0 ? tunnel.ServerAddresses[tunnel.DialAttempt % tunnel.ServerAddresses.Count] : null;

    /// <summary>
    /// Как часто полная сверка проверяет, что фильтры группы Direct на месте. Их десятки тысяч, и счёт идёт
    /// перечислением всех фильтров системы (около 300 мс); небольшие группы защиты проверяются каждую сверку.
    /// </summary>
    internal static readonly TimeSpan DirectFilterCheckInterval = TimeSpan.FromMinutes(10);

    private void EnsureProtection()
    {
        var inputs = ProtectionInputs();
        var installed = Facts.ForceProtection ? InstalledFilterCounts() : null;
        var changed = _filterPlanCache.Build(inputs);
        foreach (var (group, specs) in changed.ToList())
        {
            if (!GroupChanged(group, specs, installed))
            {
                changed.Remove(group);
            }
        }

        if (changed.Count == 0)
        {
            return;
        }

        var counts = _deps.Wfp.ReplaceGroups(changed,
            (done, total) => ReportFilterItems("Обновление фильтров защиты", done, total));
        foreach (var (group, specs) in changed)
        {
            Facts.AppliedFilters[group] = (specs, counts[group]);
        }

        _wifiRecorder?.Note("Служба: заменены группы фильтров " + string.Join(", ", changed.Select(p =>
            string.Create(CultureInfo.InvariantCulture, $"{p.Key} ({counts[p.Key]})"))));
        if (_deps.Logger.IsEnabled(LogLevel.Debug))
        {
            _deps.Logger.LogDebug("WFP: заменены группы {Groups}", string.Join(", ", changed.Select(p =>
                string.Create(CultureInfo.InvariantCulture, $"{p.Key} (правил {p.Value.Count}, фильтров {counts[p.Key]})"))));
        }
    }

    private IReadOnlyDictionary<FilterGroup, int> InstalledFilterCounts()
    {
        var now = _deps.Time.GetUtcNow();
        var includeDirect = now - Facts.LastDirectFilterCheck >= DirectFilterCheckInterval;
        var counts = _deps.Wfp.InstalledCounts(includeDirect);
        if (includeDirect)
        {
            Facts.LastDirectFilterCheck = now;
        }

        return counts;
    }

    /// <summary>
    /// Выбирает группу, если изменился план или (при полной сверке) число фильтров в системе. Группы,
    /// которой нет в подсчёте, проверка расхождения не касается.
    /// </summary>
    private bool GroupChanged(FilterGroup group, IReadOnlyList<FilterSpec> specs, IReadOnlyDictionary<FilterGroup, int>? installed)
    {
        var unchanged = Facts.AppliedFilters.TryGetValue(group, out var applied)
            && (ReferenceEquals(applied.Specs, specs) || applied.Specs.SequenceEqual(specs, FilterSpecComparer.Instance));
        var drifted = unchanged && installed is not null && installed.TryGetValue(group, out var installedCount) && installedCount != applied.Count;
        if (unchanged && !drifted)
        {
            return false;
        }

        if (drifted)
        {
            Journal("Ошибка", $"Фильтры группы {group} изменены извне: восстанавливаются.");
        }

        return true;
    }

    private void EnsureRoutes()
    {
        var desired = new List<RouteKey>();
        var halfRouteTunnel = HalfRouteTunnel();
        if (Facts.Primary is { DefaultGateway: { } gateway } primary)
        {
            // Сервер в локальной сети основного адаптера (или сам шлюз) достижим напрямую: его /32 — тоже
            // on-link, без шлюза. Иначе маршрут через шлюз перекрыл бы прямой путь, а роутер без hairpin его не вернёт.
            desired.AddRange(AllServerAddresses().Select(a => new RouteKey(new Ipv4Cidr(a, 32),
                a == gateway || primary.OnLinkPrefixes.Any(p => p.Contains(a)) ? 0u : gateway, primary.Luid)));
            desired.AddRange(PinnedCidrs(RouteTarget.Direct).Select(c => new RouteKey(c, gateway, primary.Luid)));
            desired.AddRange(StrandedRevocationAddresses().Select(a => new RouteKey(new Ipv4Cidr(a, 32), gateway, primary.Luid)));

            // «Остальной интернет» не в туннеле: его адреса идут маршрутом Windows по умолчанию, а защита пропускает
            // прямой трафик только через основной адаптер. Если Windows выбрала другой адаптер (закреплён Wi-Fi при
            // лучшей метрике Ethernet, равные метрики), прямой трафик блокировался бы весь: пара /1 ведёт его через основной.
            if (halfRouteTunnel is null && !NetworkDefault.IsVpn && !WindowsDefaultIsPrimary(primary))
            {
                desired.AddRange(HalfRoutes.Select(c => new RouteKey(c, gateway, primary.Luid)));
            }
        }

        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.Luid is not null && AdapterPresent(t.Luid.Value)))
        {
            if (tunnel.ProfileId == halfRouteTunnel)
            {
                desired.AddRange(HalfRoutes.Select(c => new RouteKey(c, 0, tunnel.Luid!.Value)));
            }

            desired.AddRange(PinnedCidrs(RouteTarget.Tunnel(tunnel.ProfileId)).Select(c => new RouteKey(c, 0, tunnel.Luid!.Value)));
            if (tunnel.Ssh is { } engine)
            {
                // Служебные адреса DNS туннеля SSH: без маршрута в его адаптер Windows отправила бы запрос другим путём.
                desired.AddRange(Enumerable.Range(0, engine.DnsServers.Count)
                    .Select(i => new RouteKey(new Ipv4Cidr(SplitVpn.Core.SshTunnel.SshTunnelDefaults.DnsAddress(i), 32), 0, tunnel.Luid!.Value)));
            }
        }

        desired.AddRange(BaseRoutes(halfRouteTunnel));

        var fingerprint = string.Create(CultureInfo.InvariantCulture, $"{desired.Count}:{desired.Aggregate(17L, (h, r) => (h * 31) + r.GetHashCode())}");
        if (fingerprint == Facts.AppliedRoutes && !Facts.ForceProtection)
        {
            return;
        }

        var result = _deps.Routes.Reconcile(desired,
            (done, total) => ReportItems("Обновление маршрутов", done, total));
        if (_deps.Logger.IsEnabled(LogLevel.Debug))
        {
            _deps.Logger.LogDebug("Маршруты: нужно {Desired}, добавлено {Added}, удалено {Removed}, ошибок {Failed}{Errors}",
                desired.Count, result.Added, result.Removed, result.Failed, result.Errors.Count == 0 ? "" : " — " + string.Join("; ", result.Errors));
        }
        if (result.Added + result.Removed + result.Failed > 0)
        {
            _wifiRecorder?.Note(string.Create(CultureInfo.InvariantCulture,
                $"Служба: маршруты - добавлено {result.Added}, удалено {result.Removed}, ошибок {result.Failed}"));
        }

        ThrowOnRouteFailure(result, "маршруты");
        if (fingerprint == Facts.AppliedRoutes && result.Added + result.Removed > 0)
        {
            Journal("Ошибка", $"Маршруты изменены извне: добавлено {result.Added}, удалено {result.Removed}.");
        }

        Facts.AppliedRoutes = fingerprint;
    }

    /// <summary>
    /// Маршрут Windows по умолчанию идёт через основной адаптер: его метрика строго лучше, чем у любого другого
    /// адаптера с маршрутом 0.0.0.0/0 (кроме наших туннелей). При равных метриках выбор Windows не определён.
    /// </summary>
    private bool WindowsDefaultIsPrimary(AdapterCandidate primary)
    {
        if (primary.DefaultRouteMetric is not { } own)
        {
            return false;
        }

        var tunnelLuids = TunnelLuids();
        return (_snapshot?.Adapters ?? []).All(a => a.Luid == primary.Luid || tunnelLuids.Contains(a.Luid)
            || !a.IsUp || a.DefaultRouteMetric is not { } other || other > own);
    }

    /// <summary>Интерфейс туннеля мог исчезнуть раньше, чем RAS сообщил об обрыве: маршрут на него не добавить.</summary>
    private bool AdapterPresent(ulong luid) => _snapshot?.Adapters.Any(a => a.Luid == luid) == true;

    /// <summary>
    /// Маршруты адресных слоёв: прямые и туннелей, кроме туннеля пары /1. Каждый адрес идёт туда же, куда
    /// при точном CIDR-покрытии каждой цели, но широкие подсети с исключениями дают меньше записей
    /// (<see cref="RouteCover"/>): при «остальном через VPN» российская база — около 12 тысяч маршрутов
    /// вместо 20. Цель 0 — путь по умолчанию: пара /1 туннеля или, при «остальном напрямую», основной адаптер.
    /// Покрытие считается по настройкам, а не по поднятым туннелям: обрыв и подъём туннеля снимают и ставят
    /// только его собственные маршруты, без перестройки тысяч прямых. Адреса цели без интерфейса при этом
    /// попадают под соседний маршрут, и их, как и прежде, держит защита («Туннель недоступен», обрыв).
    /// </summary>
    private List<RouteKey> BaseRoutes(Guid? halfRouteTunnel)
    {
        var policy = Facts.Policy!;
        var primary = Facts.Primary is { DefaultGateway: { } gateway } adapter ? (adapter.Luid, Gateway: gateway) : default((ulong Luid, uint Gateway)?);
        var layers = new List<(RangeSet Ranges, int Target)>();
        var defaultTunnel = NetworkDefault.IsTunnel(out var defaultId) ? defaultId : (Guid?)null;

        // Цель 0. У группы «остального интернета» своего интерфейса нет: исключения к ней невозможны.
        // Интерфейс туннеля мог исчезнуть раньше, чем RAS сообщил об обрыве: маршрут на него не добавить.
        var restRoutable = defaultTunnel is not null || !NetworkDefault.IsVpn;
        RouteKey? Rest(Ipv4Cidr c) =>
            defaultTunnel is not null
                ? halfRouteTunnel is { } half && Facts.Tunnels.GetValueOrDefault(half)?.Luid is { } luid && AdapterPresent(luid) ? new RouteKey(c, 0, luid) : null
                : primary is { } p ? new RouteKey(c, p.Gateway, p.Luid) : null;

        // Основной адаптер без шлюза (PPPoE, модем) получает маршруты без следующего узла: на них Windows тоже
        // ставит маршрут последнего адреса, как на туннели.
        var primaryOnLink = primary is { Gateway: 0 };
        var targets = new List<Func<Ipv4Cidr, RouteKey?>> { Rest };
        var properties = new List<CoverTarget> { new(restRoutable, OnLink: defaultTunnel is not null || primaryOnLink) };
        // Номер цели покрытия для цели закрепления правилом домена; неизвестная цель — -1.
        var indexOf = new Dictionary<RouteTarget, int> { [RouteTarget.Direct] = 0 };
        if (defaultTunnel is not null)
        {
            indexOf[RouteTarget.Tunnel(defaultTunnel.Value)] = 0;
        }

        // При «остальном напрямую» прямые адреса и есть цель 0: своих маршрутов им не нужно. Адреса серверов VPN
        // идут напрямую своими маршрутами /32 (EnsureRoutes): в покрытии они прямые, иначе под широким прямым
        // маршрутом им понадобилось бы исключение в туннель, и второй /32 увёл бы транспорт туннеля в другой туннель.
        if (NetworkDefault.IsVpn)
        {
            indexOf[RouteTarget.Direct] = targets.Count;
            layers.Add((DirectLayer(policy), targets.Count));
            targets.Add(c => primary is { } p ? new RouteKey(c, p.Gateway, p.Luid) : null);
            properties.Add(new CoverTarget(true, OnLink: primaryOnLink));
        }

        foreach (var id in policy.Tunnels.Where(id => id != defaultTunnel && _settings.Profile(id) is not null))
        {
            var ranges = policy.RangesFor(id);
            if (ranges.Count == 0)
            {
                continue;
            }

            indexOf[RouteTarget.Tunnel(id)] = targets.Count;
            layers.Add((ranges, targets.Count));
            targets.Add(c => Facts.Tunnels.GetValueOrDefault(id)?.Luid is { } luid && AdapterPresent(luid) ? new RouteKey(c, 0, luid) : null);
            properties.Add(new CoverTarget(true, OnLink: true, HoldsDefault: defaultTunnel is null));
        }

        if (_routeCover is not { } cached
            || !ReferenceEquals(cached.Local, policy.LocalRanges)
            || !cached.Targets.SequenceEqual(properties)
            || !cached.Layers.Select(l => l.Ranges).SequenceEqual(layers.Select(l => l.Ranges), ReferenceEqualityComparer.Instance))
        {
            List<CoverRoute> routes;
            try
            {
                routes = RouteCover.Build(layers, properties, policy.LocalRanges);
            }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
            {
                // Прежняя схема — точное покрытие каждой цели — всегда возможна: связь важнее числа маршрутов.
                _deps.Logger.LogWarning(ex, "Маршруты с исключениями не построены, ставится точное покрытие");
                routes = layers.SelectMany(l => l.Ranges.ToCidrs().Select(c => new CoverRoute(c, l.Target))).ToList();
            }

            cached = new RouteCoverCache(layers, properties, policy.LocalRanges, routes);
            _routeCover = cached;
        }

        // Закреплённые адреса и серверы получают свои /32 (EnsureRoutes): второй /32 из покрытия не нужен.
        int PinIndex(uint address) => policy.PinTarget(address) is { } pin ? indexOf.GetValueOrDefault(pin, -1) : -2;
        var result = new List<RouteKey>(cached.Routes.Count);
        foreach (var route in cached.Routes)
        {
            if (route.Cidr.PrefixLength == 32 && (policy.IsPinned(route.Cidr.Network) || IsServer(policy, route.Cidr.Network)))
            {
                continue;
            }

            var last = route.Cidr.ToRange().End;
            if (properties[route.Target].OnLink && route.Cidr.PrefixLength <= RouteCover.MaxBroadcastPrefix
                && PinIndex(last) is var pinned && pinned != -2 && pinned != route.Target)
            {
                // Последний адрес закреплён правилом домена за другой целью: маршрут Windows на этот адрес перекрыл бы /32 закрепления.
                foreach (var piece in BroadcastSafePieces(route, cached, PinIndex))
                {
                    if (targets[route.Target](piece) is { } part)
                    {
                        result.Add(part);
                    }
                }

                continue;
            }

            if (targets[route.Target](route.Cidr) is { } key)
            {
                result.Add(key);
            }
        }

        return result;
    }

    /// <summary>
    /// Части маршрута цели без шлюза, на последних адресах которых нет адресов других целей. Маршрут делится пополам,
    /// пока последний адрес части не станет своим или часть не станет /31 (на /31 и /32 Windows маршрута последнего
    /// адреса не ставит). Часть целиком под более узким маршрутом покрытия не нужна: её адреса решает он.
    /// </summary>
    internal static List<Ipv4Cidr> BroadcastSafePieces(CoverRoute route, RouteCoverCache cover, Func<uint, int> pinIndex)
    {
        var pieces = new List<Ipv4Cidr>();
        int TargetAt(uint address) => pinIndex(address) is var pinned and not -2
            ? pinned
            : cover.Layers.FirstOrDefault(l => l.Ranges.Contains(address)).Target;
        bool Covered(Ipv4Cidr piece)
        {
            for (var length = piece.PrefixLength; length > route.Cidr.PrefixLength; length--)
                if (cover.Prefixes.Contains(new Ipv4Cidr(piece.Network & Ipv4Cidr.MaskOf(length), length))) return true;
            return false;
        }

        void Split(Ipv4Cidr piece)
        {
            if (piece != route.Cidr && Covered(piece))
            {
                return;
            }

            if (piece.PrefixLength > RouteCover.MaxBroadcastPrefix
                || (piece != route.Cidr && TargetAt(piece.ToRange().End) == route.Target))
            {
                pieces.Add(piece);
                return;
            }

            var length = piece.PrefixLength + 1;
            Split(new Ipv4Cidr(piece.Network, length));
            Split(new Ipv4Cidr(piece.Network | (1u << (32 - length)), length));
        }

        Split(route.Cidr);
        return pieces;
    }

    private static bool IsServer(CompiledPolicy policy, uint address) => policy.ServerAddresses.Contains(address);

    /// <summary>
    /// Адреса проверки отзыва, которые по политике принадлежат не поднятому дополнительному туннелю. Без своего
    /// маршрута проверка ушла бы под пару /1 туннеля «остального интернета», где её заблокировал бы «Туннель
    /// недоступен», а разрешение проверки отзыва действует только на основном адаптере. Пока проверка нужна, такой
    /// адрес получает /32 через основной адаптер: прочий трафик к нему и так заблокирован, пока его туннель лежит.
    /// Адресам носителей «остального интернета» маршрут не нужен: без их пары /1 они и так идут через основной адаптер.
    /// </summary>
    private List<uint> StrandedRevocationAddresses()
    {
        if (Facts.Policy is not { } policy || Facts.RevocationPins.Count == 0)
        {
            return [];
        }

        var carriers = DefaultCarriers.ToHashSet();
        return Facts.RevocationPins.Keys.Where(address => policy.Classify(address) is { Decision: Decision.Vpn, Tunnel: { } id }
            && !carriers.Contains(id)
            && !(Facts.Tunnels.GetValueOrDefault(id)?.Luid is { } luid && AdapterPresent(luid))).ToList();
    }

    /// <summary>
    /// Прямой слой покрытия: прямые адреса политики и адреса серверов VPN. Политика пересобирается и при каждом
    /// закреплении домена, поэтому слой хранится по набору прямых адресов, а не по объекту политики: иначе
    /// покрытие считалось бы заново на каждый ответ DNS.
    /// </summary>
    private RangeSet DirectLayer(CompiledPolicy policy)
    {
        if (_directLayer is not { } cached
            || !ReferenceEquals(cached.Direct, policy.DirectRanges)
            || !ReferenceEquals(cached.Local, policy.LocalRanges)
            || !cached.Servers.SequenceEqual(policy.ServerAddresses))
        {
            var servers = RangeSet.From(policy.ServerAddresses.Select(Ipv4Range.Host));
            cached = new DirectLayerCache(policy.DirectRanges, policy.LocalRanges, policy.ServerAddresses.ToArray(),
                servers.Count == 0 ? policy.DirectRanges : policy.DirectRanges.Union(servers.Subtract(policy.LocalRanges)));
            _directLayer = cached;
        }

        return cached.Ranges;
    }

    private sealed record DirectLayerCache(RangeSet Direct, RangeSet Local, uint[] Servers, RangeSet Ranges);

    private DirectLayerCache? _directLayer;

    internal sealed record RouteCoverCache(
        IReadOnlyList<(RangeSet Ranges, int Target)> Layers, IReadOnlyList<CoverTarget> Targets, RangeSet Local, List<CoverRoute> Routes)
    {
        public HashSet<Ipv4Cidr> Prefixes { get; } = Routes.Select(r => r.Cidr).ToHashSet();
    }

    private RouteCoverCache? _routeCover;

    /// <summary>
    /// Туннель, который забирает «остальной интернет» парой маршрутов /1. У группы такого туннеля нет:
    /// её участники получают точные маршруты своих долей.
    /// </summary>
    private Guid? HalfRouteTunnel() =>
        NetworkDefault.IsTunnel(out var id) && Facts.Tunnels.GetValueOrDefault(id)?.Luid is not null ? id : null;

    /// <summary>
    /// Адреса из правил для доменов, закреплённые за указанной целью. Берутся из скомпилированной политики:
    /// там группы уже раскрыты в участников, а адреса, которые держат за собой адресные слои (сервер VPN,
    /// DNS службы, сеть адаптера), закреплению не подлежат.
    /// </summary>
    private List<Ipv4Cidr> PinnedCidrs(RouteTarget target) =>
        Facts.Policy!.PinsFor(target).Select(p => new Ipv4Cidr(p.Address, 32)).ToList();

    private static void ThrowOnRouteFailure(RouteApplyResult result, string step)
    {
        if (result.Failed > 0)
        {
            throw new InvalidOperationException($"{step}: не применено {result.Failed} ({string.Join("; ", result.Errors.Take(3))})");
        }
    }

    private void SaveServerCache()
    {
        var known = _state.Servers.ToDictionary(s => s.ProfileId);
        _state = _state with
        {
            Servers = Facts.Tunnels.Values
                .Where(t => t.ServerAddresses.Count > 0)
                .Select(t => new ServerCacheEntry(
                    t.ProfileId,
                    t.ServerAddresses.Select(Ipv4.Format).ToList(),
                    t.ServerResolvedUtc,
                    known.GetValueOrDefault(t.ProfileId)?.Fingerprint,
                    t.RevocationHosts,
                    HoldsServerPath(t) ? t.SessionServerAddresses.Select(Ipv4.Format).ToList() : [],
                    // В списке туннеля только узлы проверенного сертификата: непроверенный его очищает.
                    RevocationHostsTrusted: t.RevocationHosts.Count > 0,
                    SessionDns: known.GetValueOrDefault(t.ProfileId)?.SessionDns))
                .Concat(known.Values.Where(entry => _settings.Profile(entry.ProfileId) is not null &&
                    Facts.Tunnels.GetValueOrDefault(entry.ProfileId)?.ServerAddresses.Count is null or 0))
                .ToList(),
        };
        // Кеш адресов нужен только после перезапуска службы: занятый файл состояния (антивирус) не должен обрывать
        // обработку нового адреса сервера до сверки - иначе политика и фильтры жили бы со старыми адресами до
        // периодической сверки. Состояние в памяти уже новое, запись повторит тик (_recoveryWritePending).
        try
        {
            _deps.Stores.SaveState(_state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _recoveryWritePending = true;
            _deps.Logger.LogWarning(ex, "Адреса VPN-серверов не сохранены в файл состояния: повтор на следующем тике");
        }
    }

    /// <summary>
    /// Запоминает, с какими параметрами входа поднято соединение туннеля. Туннель, у которого адресов сервера
    /// ещё нет (пробное подключение при выключенном VPN), сохранённые адреса не стирает: по ним служба после
    /// перезапуска сразу открывает путь к серверу. Отпечаток нужен только чтобы подхватить соединение после
    /// перезапуска службы, поэтому сбой записи файла состояния (антивирус, полный диск) дозвон не останавливает:
    /// состояние в памяти уже новое, и его сохранит следующая запись.
    /// </summary>
    private void RememberFingerprint(TunnelFacts tunnel, string fingerprint)
    {
        var others = _state.Servers.Where(s => s.ProfileId != tunnel.ProfileId).ToList();
        var current = _state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId)
            ?? new ServerCacheEntry(tunnel.ProfileId, tunnel.ServerAddresses.Select(Ipv4.Format).ToList(), tunnel.ServerResolvedUtc);
        // DNS прежнего сеанса сбрасывается: новый сеанс запишет свой, когда служба прочитает его с адаптера.
        others.Add(tunnel.ServerAddresses.Count == 0
            ? current with { Fingerprint = fingerprint, SessionDns = null }
            : current with
            {
                Fingerprint = fingerprint,
                SessionDns = null,
                Addresses = tunnel.ServerAddresses.Select(Ipv4.Format).ToList(),
                SessionAddresses = tunnel.SessionServerAddresses.Select(Ipv4.Format).ToList(),
            });
        _state = _state with { Servers = others };
        try
        {
            _deps.Stores.SaveState(_state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _deps.Logger.LogWarning(ex, "Отпечаток подключения {Name} не сохранён в файл состояния", tunnel.Name);
        }
    }

    /// <summary>
    /// Адреса серверов без сети: IP из профиля или сохранённые. Без них первая сверка после перезапуска
    /// службы сняла бы маршрут /32 и разрешение к серверу — и оборвала подхваченное SSTP-соединение.
    /// </summary>
    private void PreloadServerAddresses()
    {
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.ServerAddresses.Count == 0))
        {
            var profile = _settings.Profile(tunnel.ProfileId);
            if (!TryParseServer(profile, out var server))
            {
                continue;
            }

            if (Ipv4.TryParse(server.Host, out var literal))
            {
                tunnel.ServerAddresses = [literal];
            }
            else if (_state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId) is { } cached)
            {
                // Кеш прежней версии мог сохранить и недопустимые адреса: он проверяется, как свежий ответ DNS.
                tunnel.ServerAddresses = UsableServerAddresses(tunnel, server.Host, cached.Addresses.Select(Ipv4.Parse).ToList());
                tunnel.ServerResolvedUtc = cached.ResolvedUtc;
            }
        }

        PreloadRevocationHosts();
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.HasSession && t.SessionServerAddresses.Count == 0))
        {
            var cached = _state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId);
            // Кеш без адресов сеанса (прежняя версия): берётся весь список как есть - любой из адресов может нести
            // живой сеанс, и закрывать ему путь нельзя.
            tunnel.SessionServerAddresses = (cached?.SessionAddresses is { Count: > 0 } active ? active : cached?.Addresses) is { Count: > 0 } known
                ? known.Select(Ipv4.Parse).ToArray() : tunnel.ServerAddresses.ToArray();
            NarrowToSessionEndpoint(tunnel);

            // DNS, выданный сервером подхваченному соединению: на адаптере туннеля уже стоит наш 127.0.0.1,
            // и без сохранённой копии запросы ушли бы на запасные публичные DNS вместо внутреннего.
            if (tunnel.Protocol != VpnProtocol.AnyConnect && tunnel.VpnDns.Count == 0 && cached?.SessionDns is { Count: > 0 } dns)
            {
                tunnel.VpnDns = dns.Select(Ipv4.Parse).ToList();
            }
        }

        // Имя сервера закреплено за тем, что сейчас открыто. Сюда же попадает профиль, включённый обратно при работающем
        // посреднике: закрепление его имени сняли при выключении, а новое разрешение будет только через час. Без
        // закрепления RAS спросил бы имя сервера у посредника и получил бы отказ (туннель «остального интернета» лежит)
        // или адрес через чужой туннель.
        if (_deps.DnsProxy.IsRunning)
        {
            PinServerNames();
        }
    }

    /// <summary>
    /// Узлы проверки отзыва из кеша: без них первый дозвон после перезапуска службы снова упёрся бы
    /// в закрытый список отзыва и ждал бы новой пробы.
    /// </summary>
    private void PreloadRevocationHosts()
    {
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.RevocationHosts.Count == 0))
        {
            // Кеш без признака доверия записан версиями до 0.9.6 из сертификата любого ответившего: он не используется.
            if (_state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId) is { RevocationHostsTrusted: true, RevocationHosts: { Count: > 0 } hosts })
            {
                // Кеш прежних версий мог сохранить имя из одной метки: такое правило открыло бы целую зону.
                tunnel.RevocationHosts = hosts.Where(IsRevocationHost).ToList();
            }
        }
    }

    /// <summary>Адреса DNS нужны политике до закреплений и подмены DNS интерфейса на loopback.</summary>
    private void RefreshTunnelDnsAddresses()
    {
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t is { Connection: not null, Adapter: not null }))
        {
            var current = _deps.Dns.ReadNameServer(tunnel.Adapter!.InterfaceGuid);
            if (!InterfaceDnsOps.IsLoopback(current))
            {
                var vpnDns = ParseAddresses(current);
                if (vpnDns.Count > 0)
                {
                    tunnel.VpnDns = vpnDns;
                    RememberSessionDns(tunnel);
                }
            }
        }
    }

    /// <summary>
    /// DNS сервера сохраняется в файл состояния: после перезапуска службы (обновление) подхваченное соединение
    /// уже не покажет его на адаптере, там наш 127.0.0.1. Сбой записи не мешает работе: копия в памяти есть.
    /// </summary>
    private void RememberSessionDns(TunnelFacts tunnel)
    {
        var formatted = tunnel.VpnDns.Select(Ipv4.Format).ToList();
        if (_state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId) is not { } current
            || (current.SessionDns ?? []).SequenceEqual(formatted))
        {
            return;
        }

        _state = _state with { Servers = [.. _state.Servers.Where(s => s.ProfileId != tunnel.ProfileId), current with { SessionDns = formatted }] };
        try
        {
            _deps.Stores.SaveState(_state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _deps.Logger.LogWarning(ex, "DNS подключения {Name} не сохранён в файл состояния", tunnel.Name);
        }
    }

    private void EnsureDns()
    {
        try
        {
            EnsureProxyRunning();
        }
        catch (Exception ex) when (ex is not OperationCanceledException && !_deps.DnsProxy.IsRunning)
        {
            // Посредник не слушает 127.0.0.1:53: адаптеры не должны оставаться направленными туда (см. WithdrawProxyDns).
            WithdrawProxyDns();
            throw ProxyStartFailure(ex);
        }

        // Сбой на одном адаптере или туннеле не должен оставлять без DNS остальные и посредник без настроек:
        // каждый обрабатывается отдельно, первая ошибка пробрасывается в конце (сверка отметит неполное применение).
        // Настройки посредника — после адаптеров: адреса «напрямую» берутся из только что сохранённой копии DNS адаптера.
        ExceptionDispatchInfo? failure = null;
        var tunnelLuids = TunnelLuids();
        var suffixChanged = false;
        var adapters = (_snapshot?.Adapters ?? []).Where(a => a.IsUp && a.Addresses.Count > 0 && !tunnelLuids.Contains(a.Luid) && a.DnsServers.Count > 0).ToList();

        // Сначала захват, потом запись DNS: собственный адрес адаптера объявляется DNS-сервером, только если посредник
        // занял порт на нём эксклюзивно, иначе этот порт мог бы держать чужой процесс (аудит 24.11.2026). Неудачный
        // захват повторяется на каждой сверке (не реже раза в минуту), и при успехе список DNS адаптера обновляется.
        var claimed = _deps.DnsProxy.ClaimAdapterAddresses([.. adapters.Where(IsPrimaryAdapter).Select(a => a.Addresses[0])]).ToHashSet();
        // Занятые адреса, которые ещё нельзя отпускать: нужные сейчас и те, что могли остаться DNS-сервером на адаптере,
        // где запись DNS не удалась. null - список такого адаптера не прочитан, и не отпускается ничего.
        HashSet<uint>? keep = [.. claimed];
        var processed = new HashSet<Guid>();
        foreach (var adapter in adapters)
        {
            processed.Add(adapter.InterfaceGuid);
            var dnsWritten = false;
            try
            {
                EnsureAdapterLoopback(adapter.InterfaceGuid, ProxyNameServersFor(adapter, claimed));
                dnsWritten = true;
                suffixChanged |= EnsureSearchList(adapter.InterfaceGuid);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failure ??= ExceptionDispatchInfo.Capture(ex);
                if (!dnsWritten && keep is not null && !KeepListedAddresses(adapter.InterfaceGuid, keep))
                {
                    keep = null;
                }
            }
        }

        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t is { Connection: not null, Adapter: not null }))
        {
            try
            {
                // DNS туннеля целиком наш (при отключении он очищается): исходный IPv6-список пуст, и ::1,
                // оставшийся без слушателя на [::1]:53, снимается.
                var guid = tunnel.Adapter!.InterfaceGuid;
                if (InterfaceDnsOps.IsLoopback(_deps.Dns.ReadNameServer(guid)) && _deps.Dns.Ipv6LoopbackMatches(guid, originalV6: ""))
                {
                    continue;
                }

                _deps.Dns.ApplyLoopback(guid, originalV6: "");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failure ??= ExceptionDispatchInfo.Capture(ex);
            }
        }

        // Сбой сброса кеша DNS не оставляет ушедшие адреса занятыми: об ошибке - после их освобождения.
        // Вызов - отдельной строкой: «failure ??= ...» не выполнил бы настройку посредника после сбоя на адаптере.
        var flushFailure = SetProxyConfiguration(BuildProxyConfiguration(), suffixChanged);
        failure ??= flushFailure;

        // Ушедшие адреса (адаптер перестал быть основным, адрес сменился) освобождаются только после записи DNS
        // адаптеров. Адрес, который после сбоя записи ещё стоит DNS-сервером на сбойном адаптере, остаётся занятым;
        // сбой на постороннем адаптере (или туннеле, которому свой адрес не ставится) прочие адреса не держит - иначе
        // прежний адрес был бы занят бессрочно, пока тот адаптер сбоит.
        if (keep is not null && !WithdrawReleasedAddresses(processed, keep))
        {
            keep = null;
        }

        if (keep is not null)
        {
            _deps.DnsProxy.ReleaseAdapterAddresses(keep);
        }

        failure?.Throw();
    }

    /// <summary>
    /// Адаптеры, которых нет среди обработанных этой сверкой (отключён, пропал адрес, перестал быть основным), но чей
    /// IPv4-список DNS - наш «адрес, 127.0.0.1» с адресом, который сейчас будет освобождён: им ставится одиночный
    /// 127.0.0.1 до освобождения. Иначе после переподключения адаптера Windows спрашивала бы освобождённый адрес:53, а
    /// его до следующей сверки мог занять процесс без прав администратора. Запись DNS по GUID работает и на
    /// отключённом адаптере. Перебираются адаптеры с копией DNS: только им служба ставит свой список (без копии он
    /// не трогается, см. <see cref="EnsureAdapterLoopback"/>). Запись не удалась - адреса списка остаются занятыми.
    /// false - список не прочитан, и не освобождается ничего.
    /// </summary>
    private bool WithdrawReleasedAddresses(HashSet<Guid> processed, HashSet<uint> keep)
    {
        foreach (var (guid, backup) in _deps.DnsBackups.Load().Where(b => !processed.Contains(b.Key)))
        {
            string current;
            try
            {
                current = _deps.Dns.ReadNameServer(guid);
            }
            catch (NativeCallException ex) when (ex.Code == 2)
            {
                // Интерфейса больше нет: спрашивать его адрес некому.
                continue;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogDebug(ex, "DNS адаптера {Interface} не прочитан: занятые адреса не освобождаются", guid);
                return false;
            }

            var released = ParseAddresses(current).Where(a => !keep.Contains(a)).ToList();
            if (released.Count == 0 || !InterfaceDnsOps.IsProxySet(current))
            {
                continue;
            }

            try
            {
                var originalV6 = InterfaceDnsOps.KnownOriginalV6(backup);
                _wifiRecorder?.Note($"Служба: DNS адаптера {guid} - было «{current}», ставится «{InterfaceDnsOps.ProxyNameServers(null)}» (адрес освобождается)");
                _deps.Dns.ApplyLoopback(guid, originalV6, InterfaceDnsOps.ProxyNameServers(null), ipv6Known: originalV6 is not null);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "DNS адаптера {Interface} не переписан: его прежний адрес остаётся занятым посредником", guid);
                keep.UnionWith(released);
            }
        }

        return true;
    }

    /// <summary>
    /// Посредник не запустился (порт 53 на 127.0.0.1 держит другая программа): адаптерам, которым служба ставила свой
    /// DNS, возвращается исходный из копий - иначе их запросы получал бы тот, кто занял порт. Наш 127.0.0.1 снимается
    /// и с туннелей. Сбой возврата не прячет причину: в ошибку сверки уходит сбой запуска посредника, а возврат и запуск
    /// повторяются на следующих сверках. Утечки DNS мимо политики нет: DNS-страж защиты (порт 53 закрыт всем, кроме
    /// loopback, самой службы и трафика туннеля) не пропускает запросы к исходным серверам, и имена не разрешаются, пока
    /// посредник не займёт порт.
    /// </summary>
    private void WithdrawProxyDns()
    {
        // Сверка повторяется, пока порт занят: кеш DNS сбрасывается, только когда что-то действительно возвращено.
        var changed = _deps.DnsBackups.Load().Count > 0;
        try
        {
            RestoreAllDns();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _deps.Logger.LogWarning(ex, "DNS адаптеров не возвращён после сбоя запуска DNS-посредника; повтор на следующей сверке");
        }

        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t.Adapter is not null))
        {
            try
            {
                var guid = tunnel.Adapter!.InterfaceGuid;
                if (InterfaceDnsOps.IsLoopback(_deps.Dns.ReadNameServer(guid)))
                {
                    _deps.Dns.ClearNameServer(guid);
                    changed = true;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "DNS туннеля {Name} не снят после сбоя запуска DNS-посредника", tunnel.Name);
            }
        }

        if (changed)
        {
            FlushDnsCacheSafely("DNS-посредник не запустился");
        }
    }

    /// <summary>
    /// Ошибка сверки с причиной: занятый порт (эксклюзивная привязка UDP к 127.0.0.1:53 не удалась - WSAEADDRINUSE или
    /// WSAEACCES) называется прямо.
    /// </summary>
    private static IOException ProxyStartFailure(Exception cause) => cause is SocketException
        {
            SocketErrorCode: SocketError.AddressAlreadyInUse or SocketError.AccessDenied,
        }
        ? new IOException(
            "DNS-посредник не запущен: порт 53 на 127.0.0.1 занят другой программой. Обычный DNS адаптеров возвращён, "
            + "имена не разрешаются до освобождения порта; служба повторяет запуск. (" + cause.Message + ")", cause)
        : new IOException("DNS-посредник не запущен: " + cause.Message + ". Обычный DNS адаптеров возвращён; служба повторяет запуск.", cause);

    /// <summary>
    /// Запись DNS адаптера не удалась: адреса из его текущего IPv4-списка DNS добавляются к удерживаемым. false - список
    /// не прочитан, и что на адаптере осталось, неизвестно.
    /// </summary>
    private bool KeepListedAddresses(Guid interfaceGuid, HashSet<uint> keep)
    {
        try
        {
            keep.UnionWith(ParseAddresses(_deps.Dns.ReadNameServer(interfaceGuid)));
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _deps.Logger.LogDebug(ex, "DNS адаптера {Interface} не прочитан после сбоя записи: занятые адреса не освобождаются", interfaceGuid);
            return false;
        }
    }

    private void EnsureProxyRunning()
    {
        if (_deps.DnsProxy.IsRunning)
        {
            return;
        }

        _deps.DnsProxy.Start();
        PinServerNames();
    }

    /// <summary>
    /// IPv4-список DNS посредника для адаптера. Основному адаптеру первым ставится его собственный адрес:
    /// Windows проверяет интернет запросом, привязанным к адаптеру, а такой запрос до 127.0.0.1 не доходит
    /// (ошибка 10049), и проверка на основном адаптере не проходила никогда. Только основному: на адресе
    /// другого адаптера порт 53 может держать чужой резолвер (DNS WSL или Hyper-V), и запросы ушли бы ему.
    /// И только если посредник занял порт на этом адресе эксклюзивно (<paramref name="claimed"/>), иначе - прежний
    /// одиночный 127.0.0.1: адрес, порт на котором держит другой процесс, первым DNS-сервером ставить нельзя.
    /// </summary>
    private string ProxyNameServersFor(AdapterCandidate adapter, HashSet<uint> claimed) =>
        InterfaceDnsOps.ProxyNameServers(
            IsPrimaryAdapter(adapter) && claimed.Contains(adapter.Addresses[0]) ? Ipv4.Format(adapter.Addresses[0]) : null);

    private bool IsPrimaryAdapter(AdapterCandidate adapter) =>
        Facts.Primary?.InterfaceGuid == adapter.InterfaceGuid && adapter.Addresses.Count > 0;

    private void EnsureAdapterLoopback(Guid interfaceGuid, string nameServerV4)
    {
        var current = _deps.Dns.ReadNameServer(interfaceGuid);
        if (InterfaceDnsOps.IsProxySet(current))
        {
            // IPv4 уже на посреднике, но список мог устареть (адрес адаптера сменился, адаптер стал или перестал
            // быть основным), а ::1 мог не встать, если слушатель на [::1]:53 появился позже, или
            // остаться от прежнего запуска, если слушателя больше нет: наш ::1 от пользовательского отличает
            // исходный IPv6-список из копии. Без копии это собственный резолвер пользователя: адаптер не трогаем.
            if (_deps.DnsBackups.Load().GetValueOrDefault(interfaceGuid) is { } stored)
            {
                var backup = CompleteIpv6Backup(interfaceGuid, stored);
                var originalV6 = InterfaceDnsOps.KnownOriginalV6(backup);
                // Исходный IPv6 неизвестен — IPv6 не сверяется: ::1 тогда не ставится (вернуть исходный было бы нечем).
                if (!InterfaceDnsOps.SameServers(current, nameServerV4)
                    || (originalV6 is not null && !_deps.Dns.Ipv6LoopbackMatches(interfaceGuid, originalV6)))
                {
                    _wifiRecorder?.Note($"Служба: DNS адаптера {interfaceGuid} - было «{current}», ставится «{nameServerV4}»");
                    _deps.Dns.ApplyLoopback(interfaceGuid, originalV6, nameServerV4, ipv6Known: originalV6 is not null);
                }
            }

            return;
        }

        var existing = _deps.DnsBackups.Load().GetValueOrDefault(interfaceGuid);
        if (existing is not null)
        {
            existing = RememberExternalDns(interfaceGuid, CompleteIpv6Backup(interfaceGuid, existing), current);
        }
        else
        {
            existing = _deps.Dns.Capture(interfaceGuid, null);
            _deps.DnsBackups.Upsert(existing);
            // Новая запись копии — новая история внешних правок.
            _externalDnsChanges.Remove(interfaceGuid);
            _contestedDns.Remove(interfaceGuid);
        }

        _wifiRecorder?.Note($"Служба: DNS адаптера {interfaceGuid} - было «{current}», ставится «{nameServerV4}»");
        var known = InterfaceDnsOps.KnownOriginalV6(existing);
        _deps.Dns.ApplyLoopback(interfaceGuid, known, nameServerV4, ipv6Known: known is not null);
    }

    /// <summary>
    /// DNS адаптера, на котором уже стоял посредник, кто-то сменил на не наш (<paramref name="current"/> — не
    /// <see cref="InterfaceDnsOps.IsProxySet"/>): пользователь вручную, панель управления, другая программа. Это его последний
    /// выбор, и отключение должно вернуть именно его, а не значение из старой копии: новое значение (IPv4, IPv6, суффиксы)
    /// записывается в копию как исходное, и только потом адаптеру снова ставится посредник. Если снятое значение совпадает
    /// с копией (запись посредника не удалась, и на адаптере остался исходный), копия не переписывается.
    /// Восстановление по-прежнему возвращает копию, только если на адаптере наш DNS (иначе «изменено пользователем»):
    /// после переписанной копии на адаптере снова посредник, и при отключении вернётся последний выбор пользователя.
    /// <para>Самая первая копия хранится рядом (<see cref="InterfaceDnsBackup.FirstOriginal"/>). Если DNS адаптера
    /// переписывают извне <see cref="ContestedDnsChanges"/> раза за <see cref="ContestedDnsWindow"/> — это не выбор
    /// человека, а борьба с другой программой (чужой VPN-клиент ставит свой DNS при каждом подключении): копия
    /// возвращается к первой, и до перезапуска службы или новой записи копии адаптер больше ничего не запоминает (в журнал —
    /// один раз).</para>
    /// </summary>
    private InterfaceDnsBackup RememberExternalDns(Guid interfaceGuid, InterfaceDnsBackup existing, string current)
    {
        if (_contestedDns.Contains(interfaceGuid))
        {
            return existing;
        }

        // Сначала снимок: совпадает с копией — это не правка извне (запись посредника не удалась, и на адаптере остался
        // исходный DNS, или возврат был неполным). Такая сверка не считается правкой и не пишется в журнал: иначе
        // постоянный сбой записи за три сверки ошибочно объявил бы адаптер «спорным».
        var fresh = _deps.Dns.Capture(interfaceGuid, existing);
        if (InterfaceDnsOps.SameServers(fresh.NameServerV4, existing.NameServerV4)
            && InterfaceDnsOps.SameServers(fresh.NameServerV6, existing.NameServerV6)
            && fresh.Ipv6Unknown == existing.Ipv6Unknown
            && string.Equals(fresh.SearchList, existing.SearchList, StringComparison.OrdinalIgnoreCase))
        {
            return existing;
        }

        var now = _deps.Time.GetTimestamp();
        if (!_externalDnsChanges.TryGetValue(interfaceGuid, out var seen))
        {
            seen = new Queue<long>();
            _externalDnsChanges[interfaceGuid] = seen;
        }

        seen.Enqueue(now);
        while (seen.Count > 0 && _deps.Time.GetElapsedTime(seen.Peek(), now) > ContestedDnsWindow)
        {
            seen.Dequeue();
        }

        var first = existing.FirstOriginal ?? existing;
        if (seen.Count >= ContestedDnsChanges)
        {
            _contestedDns.Add(interfaceGuid);
            _externalDnsChanges.Remove(interfaceGuid);
            var restored = first with { FirstOriginal = null };
            _deps.DnsBackups.Upsert(restored);
            Journal("Предупреждение", $"DNS адаптера переписывается извне раз за разом (последнее значение «{(current.Length > 0 ? current : "автоматически")}»): "
                + "похоже, его меняет другая программа. Исходным снова считается первый сохранённый DNS, новые значения до перезапуска службы не запоминаются; "
                + "пока возвращён локальный посредник.");
            return restored;
        }

        // Снимок сам отличает свои суффиксы шлюза от правки пользователя (по отметке применённого списка в прежней копии).
        // Первая копия едет дальше без вложенной истории: хранится одна, самая первая.
        var remembered = fresh with { FirstOriginal = first with { FirstOriginal = null } };
        _deps.DnsBackups.Upsert(remembered);
        Journal("Предупреждение", $"DNS адаптера изменён извне на «{(current.Length > 0 ? current : "автоматически")}»: "
            + "это значение запомнено как исходное и вернётся при отключении VPN, а пока возвращён локальный посредник.");
        return remembered;
    }

    /// <summary>
    /// IPv6-часть копии неизвестна (при снимке чтение временно не удалось): чтение повторяется на каждой сверке,
    /// и при успехе копия дополняется исходным IPv6-списком. IPv4-часть копии не меняется.
    /// </summary>
    private InterfaceDnsBackup CompleteIpv6Backup(Guid interfaceGuid, InterfaceDnsBackup backup)
    {
        if (!backup.Ipv6Unknown)
        {
            return backup;
        }

        var fresh = _deps.Dns.Capture(interfaceGuid, backup);
        if (fresh.Ipv6Unknown)
        {
            return backup;
        }

        var completed = backup with { NameServerV6 = fresh.NameServerV6, Ipv6Unknown = false };
        _deps.DnsBackups.Upsert(completed);
        return completed;
    }

    /// <summary>
    /// Суффиксы шлюзов AnyConnect с установленным сеансом — в список поиска адаптера после исходных, чтобы короткие имена
    /// («ws-001») дополнялись, как у Cisco-клиента. Запрос уходит в посредник, а он по доменному правилу — в DNS шлюза.
    /// Суффиксы на адаптере туннеля Windows не использует: у того нет своих DNS-серверов.
    /// </summary>
    private bool EnsureSearchList(Guid interfaceGuid)
    {
        if (_deps.DnsBackups.Load().GetValueOrDefault(interfaceGuid) is not { } backup)
        {
            return false;
        }

        // Суффиксы шлюза — только имена из двух и более меток, не публичные зоны: «ru» или «com.ru» в списке
        // поиска дописывались бы к любому короткому имени и отправляли запросы в чужие зоны.
        var current = string.Join(",", SplitSuffixes(_deps.Dns.ReadSearchList(interfaceGuid)));
        if (backup.AppliedSearchList is { } applied && !string.Equals(current, applied, StringComparison.OrdinalIgnoreCase))
        {
            backup = backup with { SearchList = current, AppliedSearchList = current };
            _deps.DnsBackups.Upsert(backup);
        }
        var original = SplitSuffixes(backup.SearchList);
        var gateway = Facts.Tunnels.Values
            .Where(t => t is { IsUp: true, Session: not null })
            .SelectMany(t => t.Session!.DnsSuffixes())
            .Select(s => s.Trim().TrimEnd('.'))
            .Where(Core.Dns.PublicSuffixes.IsSearchListSuffix);
        var desired = string.Join(",", original.Concat(gateway).Distinct(StringComparer.OrdinalIgnoreCase));
        if (string.Equals(current, desired, StringComparison.OrdinalIgnoreCase)) return false;

        // Отметка записывается до самого списка (иначе удачная запись списка без отметки выглядела бы правкой
        // пользователя), но при сбое записи списка возвращается прежней: на адаптере остался прежний список, и
        // следующая сверка не должна принять его - с суффиксами прежнего шлюза - за исходный пользовательский.
        _deps.DnsBackups.Upsert(backup with { AppliedSearchList = desired });
        try
        {
            _deps.Dns.SetSearchList(interfaceGuid, desired);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            try
            {
                _deps.DnsBackups.Upsert(backup);
            }
            catch (Exception restore) when (restore is IOException or UnauthorizedAccessException)
            {
                _deps.Logger.LogWarning(restore, "Копия DNS адаптера {Interface} не возвращена после сбоя записи списка суффиксов", interfaceGuid);
            }

            throw;
        }

        return true;
    }

    private static List<string> SplitSuffixes(string list) =>
        list.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries).ToList();

    private DnsProxyConfiguration BuildProxyConfiguration()
    {
        var local = _settings.LocalDnsSuffixes.Count > 0 && Facts.Primary is { } p
            ? new DnsRoute((Ipv4.TryParse(_settings.LocalDnsServer, out var localDns)
                ? [localDns] : ServiceDnsAddresses()).Select(Endpoint).ToList(), p.InterfaceIndex)
            : null;
        var configuration = new DnsProxyConfiguration
        {
            // Сравнение в посреднике — с теми же нормализованными суффиксами, что прошли проверку настроек.
            LocalSuffixes = _settings.LocalDnsSuffixes.Select(SettingsSerializer.NormalizeSuffix).Where(s => s.Length > 0).ToList(),
            Local = local,
            DomainRoutes = BuildDomainRoutes(),
        };

        if (DnsAnchor is { } anchor)
        {
            return configuration with { Mode = DnsProxyMode.Online, Tunnel = TunnelDnsRoute(anchor) };
        }

        // «Остальной интернет» напрямую — не обрыв: DNS идёт исходным путём, иначе без опорного туннеля не разрешается ни одно имя.
        // Носители, положенные пользователем, - не обрыв и для «Разрешить всё»: их трафик заблокирован, DNS тоже.
        // Отсутствие носителя (в том числе правило сети «Блокировать») не является обрывом.
        var carriers = DefaultCarriers;
        var outage = _state.Intent == Intent.Connected && carriers.Any(id =>
            Facts.Tunnels.GetValueOrDefault(id) is { Paused: false });
        var directAllowed = NetworkDefault.Kind == TargetKind.Direct
            || (outage && (_settings.DnsDirectOnOutage || _settings.OutageMode == OutageMode.AllowAll));
        return directAllowed && Facts.Primary is { } primary
            ? configuration with { Mode = DnsProxyMode.DirectAllowed, Direct = new DnsRoute(ServiceDnsAddresses().Select(Endpoint).ToList(), primary.InterfaceIndex) }
            : configuration with { Mode = DnsProxyMode.Offline };
    }

    /// <param name="publicFallback">
    /// Без своих DNS туннель разрешает через публичные резолверы (1.1.1.1, 8.8.8.8). Для AnyConnect так только общий путь
    /// имён опорного туннеля: имена правил для доменов и split DNS шлюза тогда не разрешаются (false - маршрута нет),
    /// иначе внутренние имена компании ушли бы к публичным резолверам.
    /// </param>
    private DnsRoute? TunnelDnsRoute(TunnelFacts tunnel, bool publicFallback = true)
    {
        if (tunnel.Adapter is not { } adapter)
        {
            return null;
        }

        if (tunnel.Protocol is VpnProtocol.SshVpn or VpnProtocol.WireGuard)
        {
            // Запросы идут на служебные адреса туннеля: движок подменяет их настоящими серверами DNS. Маршрут на
            // служебные адреса ведёт только в этот адаптер и не зависит от правил маршрутизации. UDP через SSH не
            // передаётся, поэтому сразу TCP.
            var count = tunnel.Ssh?.DnsServers.Count ?? 0;
            return count == 0 ? null : new DnsRoute(
                Enumerable.Range(0, count).Select(i => Endpoint(SplitVpn.Core.SshTunnel.SshTunnelDefaults.DnsAddress(i))).ToList(), adapter.InterfaceIndex,
                TcpOnly: tunnel.Protocol == VpnProtocol.SshVpn, RetryTcpOnSilence: tunnel.Protocol == VpnProtocol.WireGuard);
        }

        // У AnyConnect свои DNS шлюза: общий «DNS через VPN» из настроек к ним не относится.
        var upstream = tunnel.Protocol == VpnProtocol.AnyConnect ? [] : UpstreamDnsAddresses();
        if (upstream.Count == 0 && tunnel.VpnDns.Count == 0 && !publicFallback && tunnel.Protocol == VpnProtocol.AnyConnect)
        {
            return null;
        }

        var servers = upstream.Count > 0 ? upstream : tunnel.VpnDns.Count > 0 ? [.. tunnel.VpnDns] : FallbackUpstreams.ToList();

        return new DnsRoute(servers.Select(Endpoint).ToList(), adapter.InterfaceIndex);
    }

    /// <summary>Правила для доменов: имя разрешается по тому же пути, по которому пойдёт трафик.</summary>
    private List<DomainRoute> BuildDomainRoutes() => BuildDomainRoutes(out _);

    /// <param name="revocationSuffixes">
    /// Служебные имена, для которых добавлен маршрут с закреплением только порта: узлы проверки отзыва и веб-проверка
    /// интернета Windows.
    /// </param>
    private List<DomainRoute> BuildDomainRoutes(out HashSet<string> revocationSuffixes)
    {
        var routes = new List<DomainRoute>(_settings.DomainRules.Count);
        foreach (var rule in _settings.DomainRules)
        {
            var suffix = SettingsSerializer.NormalizeSuffix(rule.Suffix);
            if (suffix.Length == 0)
            {
                continue;
            }

            var route = DomainDnsRoute(rule.Target);

            // Цель правила недоступна: имя не разрешается вовсе. Общий DNS увёл бы частное имя
            // к провайдеру или в другой VPN — правило требовало не этого.
            routes.Add(new DomainRoute(suffix, rule.Target, route, PinAddresses: true, Unavailable: route is null,
                Priority: SettingsSerializer.EffectivePriority(rule.Priority, rule.FolderId, _settings.RoutingFolders)));
        }

        AddGatewayDomainRoutes(routes);
        AddGatewayHostRoutes(routes);
        revocationSuffixes = AddRevocationDomainRoutes(routes);
        AddConnectivityCheckRoutes(routes, revocationSuffixes);
        return routes;
    }

    /// <summary>
    /// Узлы проверки отзыва сертификата сервера. Перед подключением Windows идёт к ним за списком отзыва,
    /// а за kill switch наружу открыты только разрешённые адреса - и исправный сертификат отклоняется с
    /// «проверка отзыва недоступна» (0x80092013). Пока туннелю нужна эта проверка (<see cref="RevocationHostsNeeded"/>),
    /// имя разрешается напрямую, а полученный адрес получает служебное закрепление: защита открывает к нему только
    /// TCP на порт ссылки через основной адаптер, остальной трафик к адресу идёт по общей политике. Адрес лежащего
    /// дополнительного туннеля получает и маршрут через основной адаптер (<see cref="StrandedRevocationAddresses"/>).
    /// Подходящее правило пользователя важнее служебного, в том числе правило родительского домена.
    /// </summary>
    /// <returns>Имена, для которых добавлен служебный маршрут.</returns>
    private HashSet<string> AddRevocationDomainRoutes(List<DomainRoute> routes)
    {
        var added = new HashSet<string>(StringComparer.Ordinal);
        foreach (var host in RevocationHostsNeeded())
        {
            var suffix = SettingsSerializer.NormalizeSuffix(host);
            if (!IsRevocationHost(host) || MatchingDomainRule(host) is not null || routes.Exists(r => r.Suffix == suffix))
            {
                continue;
            }

            var route = DomainDnsRoute(RouteTarget.Direct);
            // Только само имя узла: его поддомены - обычные имена, они идут по политике.
            routes.Add(new DomainRoute(suffix, RouteTarget.Direct, route, PinAddresses: true, Unavailable: route is null, ExactName: true));
            added.Add(suffix);
        }

        return added;
    }

    private DnsRoute? DomainDnsRoute(RouteTarget target)
    {
        if (target.Kind == TargetKind.Direct)
        {
            return Facts.Primary is { } primary ? new DnsRoute(ServiceDnsAddresses().Select(Endpoint).ToList(), primary.InterfaceIndex) : null;
        }

        var carrier = Carriers(target).Select(id => Facts.Tunnels.GetValueOrDefault(id)).FirstOrDefault(t => t?.Luid is not null);
        return carrier is null ? null : TunnelDnsRoute(carrier, publicFallback: false);
    }

    /// <summary>
    /// Настройка посредника и сброс кешей DNS. Сбой сброса системного кеша (ipconfig не подтвердил) не бросается, а
    /// возвращается: вызывающий доводит обязательные шаги (освобождение адресов, удаление записей телефонной книги с
    /// ключами IPsec) и лишь потом сообщает об ошибке сверке. Сброс остаётся отложенным (<see cref="_dnsFlushPending"/>)
    /// и повторяется при следующей настройке посредника.
    /// </summary>
    private ExceptionDispatchInfo? SetProxyConfiguration(DnsProxyConfiguration configuration, bool suffixChanged = false)
    {
        // Сеть сменилась при тех же адаптере и DNS-адресах (другой Wi-Fi с тем же 192.168.1.1): ответы прежней
        // сети про её внутренние зоны к новой не относятся, поэтому смена сети тоже сбрасывает кеш.
        if (Facts.AppliedDnsConfiguration is { } applied && SameConfiguration(applied, configuration)
            && Facts.NetworkFingerprint == _dnsCacheNetwork && !suffixChanged && !_dnsFlushPending)
        {
            return null;
        }

        _dnsFlushPending = true;
        _deps.DnsProxy.Configuration = configuration;
        Facts.AppliedDnsConfiguration = configuration;
        Facts.DnsMode = configuration.Mode;

        // Путь разрешения сменился: ответы прежнего пути к новому не относятся (split-DNS).
        _deps.DnsProxy.ClearCache();
        try
        {
            _deps.Dns.FlushCache();
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            // В журнал ошибку пишет сверка, которой вызывающий её вернёт.
            return ExceptionDispatchInfo.Capture(ex);
        }

        _dnsCacheNetwork = Facts.NetworkFingerprint;
        _dnsFlushPending = false;
        return null;
    }

    private bool _dnsFlushPending;

    /// <summary>
    /// Кеш DNS Windows уже сброшен в этом процессе службы (любым <see cref="FlushDnsCacheSafely"/>, обычно - сбросом при
    /// первой сборке политики, когда нужна веб-проверка интернета или проверка отзыва).
    /// </summary>
    private bool _startupDnsFlushDone;

    /// <summary>
    /// Первая сверка после запуска службы снимает маршруты /32 и разрешения закреплений прежнего процесса, которых нет в
    /// файле закреплений (<see cref="RestorePinFile"/>): процесс упал до записи, закрепление истекло за время простоя или
    /// его правило изменилось. Адрес, который Windows ещё помнит по ответу прежнего процесса, пошёл бы по адресной политике -
    /// домен «в туннель» напрямую. Поэтому кеш DNS Windows сбрасывается до фильтров и маршрутов, а не после них (при настройке
    /// посредника): программа, спросившая имя после сброса, получит адрес уже с новым закреплением или временную ошибку,
    /// пока посредник не настроен, но не прежний адрес без маршрута. Программам со своим кешем адресов это не поможет.
    /// Обычно кеш уже сброшен сборкой политики (служебные закрепления «снова нужны» при первой сборке), и второй вызов
    /// ipconfig не нужен; здесь - для остальных случаев (правило пользователя на узлы веб-проверки, сбой того сброса).
    /// Сбой сброса не останавливает сверку: сброс повторит настройка посредника в этой же сверке.
    /// </summary>
    private void FlushDnsCacheBeforeFirstApply()
    {
        if (_startupDnsFlushDone || _state.Intent == Intent.Off)
        {
            return;
        }

        _startupDnsFlushDone = true;
        FlushDnsCacheSafely("перезапуск службы: несохранённые закрепления прежнего процесса снимаются");
    }

    /// <summary>
    /// Сброс системного кеша DNS вне настройки посредника. ipconfig /flushdns может не завершиться за отведённое время или
    /// вернуть ошибку: тогда сброс откладывается (<see cref="_dnsFlushPending"/>) и выполняется при ближайшей настройке
    /// посредника - в той же или следующей сверке, - а действие, ради которого он делался, не обрывается.
    /// </summary>
    private void FlushDnsCacheSafely(string reason)
    {
        try
        {
            _deps.Dns.FlushCache();
            _startupDnsFlushDone = true;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            _dnsFlushPending = true;
            _deps.Logger.LogWarning(ex, "Кеш DNS не сброшен ({Reason}): повтор при ближайшей сверке", reason);
        }
    }

    /// <summary>Сеть (<see cref="CoordinatorFacts.NetworkFingerprint"/>), при которой кеш посредника последний раз сброшен.</summary>
    private string? _dnsCacheNetwork;

    private static bool SameConfiguration(DnsProxyConfiguration a, DnsProxyConfiguration b) =>
        a.Mode == b.Mode && Describe(a.Tunnel) == Describe(b.Tunnel) && Describe(a.Direct) == Describe(b.Direct)
        && Describe(a.Local) == Describe(b.Local) && a.LocalSuffixes.SequenceEqual(b.LocalSuffixes)
        && DescribeDomains(a) == DescribeDomains(b);

    private static string Describe(DnsRoute? route) =>
        route is null ? "" : route.InterfaceIndex + ":" + string.Join(",", route.Servers) + (route.TcpOnly ? ":tcp" : route.RetryTcpOnSilence ? ":udp-tcp" : "");

    private static string DescribeDomains(DnsProxyConfiguration configuration) =>
        string.Join("|", configuration.DomainRoutes.Select(d => d.Suffix + ">" + d.Priority + ">" + d.Target + ">" + d.PinAddresses + ">" + d.Unavailable + ">" + d.ExactName + ">" + d.PinContext + ">" + Describe(d.Route)));

    private void RestoreAllDns()
    {
        // Сбой на одном адаптере не должен оставлять на 127.0.0.1 остальные: посредник после отключения уходит
        // в режим «без сети», и такие адаптеры остались бы без имён. Каждый адаптер — отдельно, первая ошибка — в конце;
        // копия неудачного адаптера сохраняется, повтор отключения вернёт и его.
        ExceptionDispatchInfo? failure = null;
        var backups = _deps.DnsBackups.Load();
        // После возврата DNS сброс выполняется при переводе посредника в Offline, даже если он уже в этом режиме.
        _dnsFlushPending |= backups.Count > 0;
        foreach (var backup in backups.Values)
        {
            try
            {
                if (_deps.Dns.Restore(backup.InterfaceGuid, backup) is DnsRestoreOutcome.Incomplete or DnsRestoreOutcome.Ipv6LoopbackRestoreFailed)
                {
                    // Без копии повторно восстановить IPv6 DNS не получится.
                    _deps.Logger.LogWarning("IPv6 DNS адаптера {Interface} не восстановлены, резервная копия сохранена", backup.InterfaceGuid);
                    failure ??= ExceptionDispatchInfo.Capture(new InvalidOperationException(
                        $"IPv6 DNS адаптера {backup.InterfaceGuid} восстановлены не полностью."));
                    continue;
                }
            }
            catch (NativeCallException ex) when (ex.Code == 2)
            {
                // Интерфейс исчез — возвращать нечего.
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _deps.Logger.LogWarning(ex, "DNS адаптера {Interface} не восстановлены, резервная копия сохранена", backup.InterfaceGuid);
                failure ??= ExceptionDispatchInfo.Capture(ex);
                continue;
            }

            _deps.DnsBackups.Remove(backup.InterfaceGuid);
        }

        failure?.Throw();
        // DNS всех адаптеров возвращён: собственный адрес адаптера больше нигде не стоит DNS-сервером, и порт 53 на
        // нём освобождается (не раньше - иначе адрес побыл бы DNS-сервером без эксклюзивного захвата).
        if (_deps.DnsProxy.IsRunning)
        {
            _deps.DnsProxy.ReleaseAdapterAddresses([]);
        }
    }

    /// <summary>Обнаружение обрывов и подхват соединений своей телефонной книги. true — состояние изменилось.</summary>
    private async Task<bool> MonitorConnectionsAsync(CancellationToken cancellationToken)
    {
        var changed = false;
        foreach (var tunnel in Facts.Tunnels.Values.ToList())
        {
            var source = "опрос:" + tunnel.ProfileId.ToString("N");
            try
            {
                changed |= await MonitorConnectionAsync(tunnel, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // Опрос, падающий на каждом тике, пишется со стеком один раз, дальше - редкой сводкой.
                _failures.Failure(source, $"Ошибка опроса подключения «{tunnel.Name}»", ex, LogLevel.Warning);
                continue;
            }

            _failures.Recovered(source, $"Опрос подключения «{tunnel.Name}» снова выполняется");
        }

        return changed;
    }

    /// <summary>
    /// Сколько опросов состояния RAS подряд может не удаться, прежде чем соединение считается потерянным: RasMan
    /// остановлен или завис, и без этого туннель навсегда числился бы поднятым, а нового дозвона не было бы.
    /// </summary>
    internal const int StatusFailuresAllowed = 3;

    /// <summary>Сколько тиков подряд «подключается» ещё не считается обрывом: RAS успевает пересогласовать канал.</summary>
    private const int ConnectingTicksAllowed = 2;

    /// <summary>Событие завершения в этом окне вокруг своего RasHangUp записи — след своего разрыва, а не решения пользователя.</summary>
    private static readonly TimeSpan OwnHangUpWindow = TimeSpan.FromSeconds(3);

    private async Task<bool> MonitorConnectionAsync(TunnelFacts tunnel, CancellationToken cancellationToken)
    {
        if (tunnel.AnyConnect is { Established: true } link && HelperAdapterTimedOut(tunnel))
        {
            link.Session.Send(new StopCommand());
            await OnAnyConnectTerminatedAsync(tunnel, link,
                new TerminatedEvent(TerminationKind.NetworkError, "интерфейс AnyConnect недоступен или потерял адрес IPv4"), cancellationToken);
            return true;
        }
        if (tunnel.Connection is not { } handle)
        {
            return false;
        }

        RasConnectionStatus status;
        try
        {
            status = _deps.Ras.GetStatus(handle);
        }
        catch (NativeCallException ex) when (++tunnel.StatusFailures >= StatusFailuresAllowed)
        {
            // Состояние не читается который тик подряд: соединение считается потерянным, а дозвон идёт по обычной
            // нарастающей паузе. Сервер о разрыве не узнал - обрыв нечистый.
            tunnel.StatusFailures = 0;
            _deps.Logger.LogWarning("RAS handle {Handle} ({Name}): состояние не читается {Count} опроса подряд (код {Code}), соединение считается потерянным",
                handle, tunnel.Name, StatusFailuresAllowed, ex.Code);
            await ReleaseDeadConnectionAsync(tunnel, handle, cancellationToken);
            OnConnectionLost(tunnel, string.Create(CultureInfo.InvariantCulture,
                $"служба RAS не сообщает состояние соединения (код {ex.Code})"), unclean: true);
            return true;
        }

        tunnel.StatusFailures = 0;
        if (status == RasConnectionStatus.Connected)
        {
            tunnel.ConnectingTicks = 0;
            var before = tunnel.Statistics;
            tunnel.Statistics = ExtendCounters(before, _deps.Ras.GetStatistics(handle));
            if (tunnel.Statistics is { } counters && (before is null || counters.BytesReceived > before.BytesReceived))
            {
                tunnel.ReceivedGrew = (_deps.Time.GetTimestamp(), counters.BytesSent);
            }
            return await CheckAdapterPresentAsync(tunnel, handle, cancellationToken);
        }

        if (status == RasConnectionStatus.Connecting && ++tunnel.ConnectingTicks <= ConnectingTicksAllowed)
        {
            return false;
        }

        tunnel.ConnectingTicks = 0;
        var since = tunnel.SessionStartedUtc ?? _deps.Time.GetUtcNow().AddMinutes(-1);
        // Событие раньше начала сеанса относится к прошлому соединению записи (например, к своему разрыву перед переподключением).
        var termination = _deps.RasTerminationReason(since, tunnel.EntryName) is { } found && found.TimeUtc >= since ? found : (RasTermination?)null;
        var reason = termination?.Code;
        _deps.Logger.LogWarning("RAS handle {Handle} ({Name}): состояние {Status}, код завершения {Reason}", handle, tunnel.Name, status, reason);

        // 631 пишет и наш собственный RasHangUp этой записи: событие рядом с ним по времени — обрыв, а не решение пользователя.
        var ownHangUp = termination is { } ended && tunnel.LastOwnHangUpUtc is { } own
            && (ended.TimeUtc - own).Duration() <= OwnHangUpWindow;
        if (status != RasConnectionStatus.Gone)
        {
            // Разорванное или зависшее соединение держит запись RAS, пока его не отпустить: без RasHangUp
            // следующий дозвон упрётся в занятую запись.
            await ReleaseDeadConnectionAsync(tunnel, handle, cancellationToken);
        }

        if (reason == UserDisconnectReason && !ownHangUp && !_settings.AutoConnect)
        {
            OnExternalDisconnect(tunnel);
        }
        else
        {
            // Чистый разрыв - только отключение пользователем (631 не от нашего RasHangUp) при автоподключении: сервер
            // получил завершение сеанса. 631 от своего разрыва мёртвого соединения, остальные коды и обрыв без кода -
            // сервер о нём мог не узнать и ещё держит прежний сеанс.
            OnConnectionLost(tunnel, "соединение VPN разорвано" + (reason is { } code ? $" (код {code})" : ""),
                unclean: reason != UserDisconnectReason || ownHangUp);
        }

        return true;
    }

    /// <summary>Сколько RAS-соединение может считаться подключённым без своего интерфейса, прежде чем оно переподключается.</summary>
    internal static readonly TimeSpan AdapterMissingTimeout = TimeSpan.FromSeconds(30);

    private bool HelperAdapterTimedOut(TunnelFacts tunnel)
    {
        if (tunnel.Luid is not null)
        {
            tunnel.AdapterMissingSinceUtc = null;
            return false;
        }

        tunnel.ResetVerification();
        var now = _deps.Time.GetUtcNow();
        tunnel.AdapterMissingSinceUtc ??= now;
        if (now - tunnel.AdapterMissingSinceUtc.Value < AdapterMissingTimeout) return false;

        // Последний снимок мог быть сделан до возвращения адреса. Проверяем адаптер перед остановкой.
        RefreshTunnelAdapters(_deps.Inventory.Capture());
        if (tunnel.Luid is null) return true;
        tunnel.AdapterMissingSinceUtc = null;
        return false;
    }

    /// <summary>
    /// RAS сообщает «подключено», а интерфейса PPP нет: не появился после дозвона или исчез. Пока срок не вышел,
    /// интерфейс ищется на каждой сверке; потом соединение разрывается и идёт обычное переподключение —
    /// иначе туннель без маршрутов так и числился бы поднятым.
    /// </summary>
    private async Task<bool> CheckAdapterPresentAsync(TunnelFacts tunnel, RasConnectionHandle handle, CancellationToken cancellationToken)
    {
        if (tunnel.Adapter is { IsUp: true, Addresses.Count: > 0 })
        {
            tunnel.AdapterMissingSinceUtc = null;
            return false;
        }

        var now = _deps.Time.GetUtcNow();
        tunnel.AdapterMissingSinceUtc ??= now;
        if (now - tunnel.AdapterMissingSinceUtc.Value < AdapterMissingTimeout)
        {
            return false;
        }

        _deps.Logger.LogWarning("RAS handle {Handle} ({Name}): интерфейс туннеля не найден за {Seconds} с", handle, tunnel.Name, AdapterMissingTimeout.TotalSeconds);
        await ReleaseDeadConnectionAsync(tunnel, handle, cancellationToken);
        // Интерфейса PPP нет (обычно сброс Wi-Fi или драйвера): наш RasHangUp не доставит серверу завершение
        // сеанса, а неудачный разрыв ReleaseDeadConnectionAsync молча пропускает. Сервер ещё держит прежний сеанс.
        OnConnectionLost(tunnel, "интерфейс VPN не найден в системе", unclean: true);
        return true;
    }

    private async Task ReleaseDeadConnectionAsync(TunnelFacts tunnel, RasConnectionHandle handle, CancellationToken cancellationToken)
    {
        try
        {
            tunnel.LastOwnHangUpUtc = _deps.Time.GetUtcNow();
            await HangUpConnectionAsync(handle, new PendingRelease(tunnel.ProfileId, tunnel.EntryName, tunnel.Name, Tracked: false), cancellationToken);
        }
        catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
        {
            // Остаток уберёт следующий дозвон этой записи.
            _deps.Logger.LogWarning(ex, "RasHangUp разорванного соединения {Name} не удался", tunnel.Name);
        }
    }

    /// <summary>
    /// Подхват соединений своей телефонной книги по именам записей. Соединение, поднятое с другими
    /// параметрами безопасности, чем в профиле сейчас, не подхватывается: оно разрывается, чтобы
    /// следующий дозвон прошёл по актуальным настройкам. Возвращает сбой (перечисления или разрыва), который
    /// сверка сообщит в конце. При сбое перечисления RAS-туннели на этом проходе не дозваниваются
    /// (<see cref="_rasConnectionsUnknown"/>), при сбое разрыва - только туннель этой записи (<see cref="_rasLeftoverNotHungUp"/>).
    /// </summary>
    private async Task<ExceptionDispatchInfo?> AdoptConnectionsAsync(CancellationToken cancellationToken)
    {
        ExceptionDispatchInfo? failure = null;
        IReadOnlyList<RasActiveConnection> own;
        try
        {
            own = _deps.Ras.FindOwnConnections();
        }
        catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
        {
            _rasConnectionsUnknown = true;
            _deps.Logger.LogWarning(ex, "Свои соединения RAS не перечислены: дозвоны RAS отложены до следующей сверки");
            return ExceptionDispatchInfo.Capture(ex);
        }

        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t is { Connection: null, Dialing: false } && VpnProtocols.UsesRas(t.Protocol)))
        {
            var match = own.FirstOrDefault(c => string.Equals(c.EntryName, tunnel.EntryName, StringComparison.OrdinalIgnoreCase));
            if (match is not null && IsReleasing(match))
            {
                // Это соединение служба сама разрывает, и RAS его ещё не отпустил: подхват вернул бы туннелю сеанс,
                // от которого он только что отказался, а повторный разрыв лишь снова ждал бы того же.
                continue;
            }

            var status = match is null ? RasConnectionStatus.Gone : _deps.Ras.GetStatus(match.Handle);
            if (tunnel.Paused)
            {
                // Положенный туннель ничего не подхватывает: иначе его трафик пошёл бы через сеанс, который пользователь
                // отключил, а интерфейс показывал бы «Отключено». Оставшийся сеанс его записи разрывается.
                if (match is not null && status is RasConnectionStatus.Connected or RasConnectionStatus.Connecting)
                {
                    await HangUpPausedLeftoverAsync(tunnel, match.Handle, cancellationToken);
                }

                continue;
            }

            if (match is null || status != RasConnectionStatus.Connected)
            {
                continue;
            }

            if (!MatchesCurrentProfile(tunnel))
            {
                // Сбой разрыва не обрывает сверку: остальные туннели подхватываются, защита и DNS применяются,
                // а занятая запись не даст дозвониться поверх старого сеанса - разрыв повторит следующая сверка.
                try
                {
                    tunnel.LastOwnHangUpUtc = _deps.Time.GetUtcNow();
                    // Пока RAS отпускает соединение в фоне, запись занята (IsReleasing): дозвон поверх него не начнётся.
                    await HangUpConnectionAsync(match.Handle, new PendingRelease(tunnel.ProfileId, tunnel.EntryName, tunnel.Name, Tracked: false), cancellationToken);
                    Journal("Сведения", $"Соединение «{tunnel.Name}» разорвано: оно было поднято с другими параметрами входа.");
                }
                catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
                {
                    // Сеанс со старыми параметрами ещё держит запись: дозвон поверх него не начинается. Остальные записи
                    // перечислены и известны - их туннели этот сбой не держит.
                    _rasLeftoverNotHungUp.Add(tunnel.ProfileId);
                    failure ??= ExceptionDispatchInfo.Capture(ex);
                    _deps.Logger.LogWarning(ex, "Соединение {Name} с другими параметрами входа не разорвано: повтор на следующей сверке", tunnel.Name);
                }

                continue;
            }

            if (TryAttachTunnel(tunnel, match.Handle) is { } attachFailure)
            {
                // Сеанс не присоединился ни с одной попытки (обычно он умер между перечислением и подхватом): его
                // остаток отпускается, а туннель поднимается обычным дозвоном. Без перехвата сбой обрывал бы всю
                // сверку на каждом тике.
                _deps.Logger.LogWarning(attachFailure, "Подхват соединения {Name} не удался: сведения о сеансе не получены", tunnel.Name);
                await ReleaseDeadConnectionAsync(tunnel, match.Handle, cancellationToken);
                continue;
            }

            Journal("Сведения", $"Подхвачено существующее соединение «{tunnel.Name}».");
        }

        return failure;
    }

    /// <summary>Отпечаток параметров подключения совпадает с тем, с которым соединение поднимали.</summary>
    private bool MatchesCurrentProfile(TunnelFacts tunnel)
    {
        if (_settings.Profile(tunnel.ProfileId) is not { } profile)
        {
            return false;
        }

        var recorded = _state.Servers.FirstOrDefault(s => s.ProfileId == tunnel.ProfileId)?.Fingerprint;
        return recorded is { } fingerprint
            ? VpnProtocols.MatchesConnectionKey(profile, fingerprint)
            : profile.Protocol == VpnProtocol.Sstp && profile.AuthMethod == AuthMethod.MsChapV2;
    }

    /// <summary>ERROR_USER_DISCONNECTION: соединение разорвал пользователь, а не сеть.</summary>
    private const uint UserDisconnectReason = 631;

    /// <summary>
    /// VPN отключили не мы (меню сети Windows, rasdial): защита сохраняется, повторов нет — пользователь сам
    /// решил отключиться. Переподключение — командой «Подключить» (или автоматически, если включено автоподключение).
    /// </summary>
    private void OnExternalDisconnect(TunnelFacts tunnel)
    {
        tunnel.ResetConnection(_deps.Time.GetUtcNow());
        tunnel.ExternallyDisconnected = true;
        var essential = EssentialTunnels();
        if (!essential.Contains(tunnel) || essential.Exists(t => t != tunnel && t.IsUp))
        {
            // Отключили один из туннелей, а «остальной интернет» по-прежнему идёт через другой: гасить всё
            // незачем. Этот туннель не дозванивается до «Подключить»; его трафик заблокирован, как при обрыве.
            Journal("Ошибка", $"«{tunnel.Name}» отключён из меню сети Windows или другой программой. Остальные подключения работают; «Подключить» — чтобы поднять его снова.");
            return;
        }

        // Сначала запись, потом память (как в ChangeIntentAsync): иначе при сбое записи на диске осталось бы «Подключено»,
        // и перезапуск службы поднял бы VPN вопреки решению пользователя. Занятый файл (антивирус) не отменяет решение:
        // оно действует в памяти, а запись повторяет тик (_recoveryWritePending).
        var updated = _state with { Intent = Intent.Protected };
        try
        {
            _deps.Stores.SaveState(updated);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _recoveryWritePending = true;
            _deps.Logger.LogWarning(ex, "Состояние после отключения извне не записано: повтор на следующем тике");
        }

        _state = updated;
        Journal("Ошибка", $"«{tunnel.Name}» отключён из меню сети Windows или другой программой. Защита сохранена; «Подключить» — чтобы подключиться снова.");
    }

    /// <summary>
    /// Обрыв соединения. Счётчик попыток обнуляет только проверенный сеанс, продержавшийся не меньше минуты:
    /// иначе «дозвон — обрыв через несколько секунд — дозвон» шёл бы без пауз, занимая службу.
    /// <paramref name="unclean"/> - обрыв, о котором сервер мог не узнать; после своего разрыва или отключения
    /// пользователем сервер сеанс завершил, и ждать его на молчащем новом сеансе незачем.
    /// </summary>
    private void OnConnectionLost(TunnelFacts tunnel, string reason, bool unclean)
    {
        var now = _deps.Time.GetUtcNow();
        var stable = tunnel.WasStableSession(now);
        // Сеанс уже решено было разорвать (HangUpPending): неудача засчитана, пауза до дозвона назначена. Его падение
        // само по себе - тот же разрыв, а не новая неудача: срок сохраняется, и пауза не растёт на лишний шаг.
        var deferred = tunnel.HangUpPending;
        var scheduled = tunnel.NextDialAt;
        tunnel.ResetConnection(now);
        if (unclean)
        {
            // Разрыв не наш: сервер о нём не знает и ещё держит прежний сеанс (см. ServerHoldWindow).
            // Чистый разрыв прежнюю отметку не снимает: сервер может ещё держать сеанс, оборванный до него.
            tunnel.UncleanDropUtc = now;
        }
        string next;
        if (deferred)
        {
            tunnel.NextDialAt = scheduled;
            var wait = scheduled > now ? scheduled - now : TimeSpan.Zero;
            next = string.Create(CultureInfo.InvariantCulture, $" Следующая попытка через {wait.TotalSeconds:F0} с.");
        }
        else
        {
            next = stable ? "" : string.Create(CultureInfo.InvariantCulture,
                $" Следующая попытка через {ScheduleRetry(tunnel, now).TotalSeconds:F0} с.");
        }
        Journal("Ошибка", $"Обрыв «{tunnel.Name}»: {reason}. Оставшиеся пути определяются действующими правилами.{next}");
    }

    private void AttachTunnel(TunnelFacts tunnel, RasConnectionHandle handle)
    {
        var projection = _deps.Ras.GetProjection(handle);
        var adapter = FindRasAdapter(tunnel, projection.ClientAddress, _deps.Inventory.Capture());
        _deps.Logger.LogInformation("Туннель {Name}: handle {Handle}, адрес {Address}, интерфейс {Interface} LUID {Luid} индекс {Index} up {Up}",
            tunnel.Name, handle, Ipv4.Format(projection.ClientAddress), adapter?.Name, adapter?.Luid, adapter?.InterfaceIndex, adapter?.IsUp);
        if (tunnel.Connection != handle)
        {
            // Счётчики нового сеанса начинаются с нуля: прежние не должны продолжать их через переход 4 ГБ.
            tunnel.Statistics = null;
            tunnel.ReceivedGrew = null;
        }

        tunnel.Connection = handle;
        tunnel.Adapter = adapter;
        tunnel.AdapterMissingSinceUtc = null;
        // Для подхваченного соединения начало сеанса — по статистике RAS, а не по времени подхвата.
        tunnel.SessionStartedUtc ??= _deps.Time.GetUtcNow() - (_deps.Ras.GetStatistics(handle)?.Duration ?? TimeSpan.Zero);
        tunnel.EverConnected = true;
        tunnel.ResetVerification();
        // Новый сеанс — новый счёт проб: пробовать его начинаем сразу и с полного числа попыток.
        tunnel.NextVerifyAt = _deps.Time.GetUtcNow();
        tunnel.SessionEndpoint = projection.ServerEndpoint;
        if (NarrowToSessionEndpoint(tunnel))
        {
            // После перезапуска службы подхваченный сеанс должен получить тот же единственный адрес.
            SaveServerCache();
        }
    }

    private bool DetectNetworkChange()
    {
        var snapshot = _deps.Inventory.Capture();
        var fingerprint = Fingerprint(snapshot);
        var changed = fingerprint != Facts.NetworkFingerprint;
        if (changed && fingerprint != _tracedFingerprint && _deps.Logger.IsEnabled(LogLevel.Debug))
        {
            // Одна строка на новое состояние сети, а не на каждый тик до его применения.
            _tracedFingerprint = fingerprint;
            _deps.Logger.LogDebug("Сеть изменилась: {Adapters}", NetworkSummary(snapshot));
        }

        return changed;
    }

    /// <summary>Последнее описанное в подробном журнале состояние сети.</summary>
    private string? _tracedFingerprint;

    /// <summary>«Wi-Fi[12] 192.168.1.5 шлюз 192.168.1.1 DNS 192.168.1.1; …» — поднятые адаптеры с адресами.</summary>
    private static string NetworkSummary(NetSnapshot snapshot) =>
        string.Join("; ", snapshot.Adapters.Where(a => a.IsUp && a.Addresses.Count > 0).OrderBy(a => a.Luid).Select(a => string.Create(CultureInfo.InvariantCulture,
            $"{a.Name}[{a.InterfaceIndex}] {string.Join(",", a.Addresses.Select(Ipv4.Format))} шлюз {(a.DefaultGateway is { } g ? Ipv4.Format(g) : "—")} метрика {a.DefaultRouteMetric?.ToString(CultureInfo.InvariantCulture) ?? "—"} DNS {string.Join(",", a.DnsServers.Select(Ipv4.Format))}")));

    private bool DetectBfeRestart()
    {
        var pid = _deps.BfeProcessId();
        if (pid == 0 || pid == Facts.BfeProcessId)
        {
            return false;
        }

        var restarted = Facts.BfeProcessId != 0;
        Facts.BfeProcessId = pid;
        if (restarted)
        {
            Journal("Ошибка", "Служба BFE перезапущена: static-фильтры пересоздаются.");
            _deps.Wfp.Reopen();
            Facts.AppliedFilters.Clear();
            Facts.ForceProtection = true;
        }

        return restarted;
    }

    /// <summary>Сеанс записи положенного туннеля: разрывается, сбой разрыва повторит следующая сверка.</summary>
    private async Task HangUpPausedLeftoverAsync(TunnelFacts tunnel, RasConnectionHandle handle, CancellationToken cancellationToken)
    {
        try
        {
            tunnel.LastOwnHangUpUtc = _deps.Time.GetUtcNow();
            await HangUpConnectionAsync(handle, new PendingRelease(tunnel.ProfileId, tunnel.EntryName, tunnel.Name, Tracked: false), cancellationToken);
            Journal("Сведения", $"Соединение «{tunnel.Name}» разорвано: подключение отключено вами.");
        }
        catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
        {
            _deps.Logger.LogWarning(ex, "Сеанс отключённого подключения {Name} не разорван: повтор на следующей сверке", tunnel.Name);
        }
    }

    /// <summary>
    /// Разрыв сеанса туннеля. RAS-соединение очередь ждёт не дольше <see cref="ActorHangUpWait"/>, остаток ожидания идёт
    /// в фоне (<see cref="HangUpConnectionAsync"/>). <paramref name="waitForRelease"/> — ждать, пока RAS отпустит
    /// соединение целиком: так разрывает снятие защиты, которому после разрыва снимать маршруты, DNS и фильтры.
    /// </summary>
    private async Task HangUpAsync(TunnelFacts tunnel, string reason, CancellationToken cancellationToken, bool refreshRoutes = true, bool waitForRelease = false)
    {
        if (tunnel.Connection is { } handle)
        {
            tunnel.LastOwnHangUpUtc = _deps.Time.GetUtcNow();
            if (waitForRelease)
            {
                await _deps.Ras.HangUpAsync(handle, cancellationToken);
                _releaseRefused.Remove(handle);
            }
            else
            {
                await HangUpConnectionAsync(handle, new PendingRelease(tunnel.ProfileId, tunnel.EntryName, tunnel.Name, Tracked: true), cancellationToken);
            }
        }

        StopAnyConnect(tunnel);
        StopSshTunnel(tunnel);
        Journal("Сведения", $"Соединение «{tunnel.Name}» разорвано: {reason}.");
        tunnel.Connection = null;
        tunnel.HangUpPending = false;
        tunnel.Session = null;
        tunnel.Adapter = null;
        tunnel.AdapterMissingSinceUtc = null;
        tunnel.ResetVerification();
        tunnel.SessionStartedUtc = null;
        tunnel.Statistics = null;
        Facts.AppliedFilters.Remove(FilterGroup.Runtime);
        if (refreshRoutes)
        {
            try
            {
                EnsureRoutesSafe();
            }
            catch (Exception ex) when (!IsShutdown(ex, cancellationToken))
            {
                // Разрыв уже состоялся и записан в модель. Сбой обновления маршрутов и фильтров (WFP, таблица
                // маршрутов) - забота сверки: она проверит всё заново на ближайшем тике. Наружу он не выходит,
                // иначе вызывающий пропустил бы то, что положено сделать после разрыва (паузу до дозвона, отметку
                // обрыва для ServerHoldWindow), и туннель переподключался бы по кругу без паузы.
                MarkInterruptedApply($"обновление маршрутов после разрыва «{tunnel.Name}»", ex);
            }
        }
    }

    /// <summary>
    /// Разрыв, решённый проверкой или контролем связи, когда сама неудача уже засчитана и пауза назначена. Сбой
    /// RasHangUp не выходит наружу и не засчитывает неудачу ещё раз: туннель отмечается <see cref="TunnelFacts.HangUpPending"/>,
    /// и разрыв повторяет сверка (<see cref="RetryPendingHangUpAsync"/>) по паузе неполного применения.
    /// </summary>
    private async Task HangUpOrDeferAsync(TunnelFacts tunnel, string reason, CancellationToken cancellationToken)
    {
        try
        {
            await HangUpAsync(tunnel, reason, cancellationToken);
        }
        catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
        {
            tunnel.HangUpPending = true;
            Journal("Ошибка", $"Не удалось разорвать соединение «{tunnel.Name}» ({reason}): {ex.Message}. Повтор на следующей сверке.");
        }
    }

    /// <summary>Повтор разрыва, отложенного <see cref="HangUpOrDeferAsync"/>. Сбой возвращается сверке: она повторится по растущей паузе.</summary>
    private async Task<ExceptionDispatchInfo?> RetryPendingHangUpAsync(TunnelFacts tunnel, CancellationToken cancellationToken)
    {
        if (!tunnel.HangUpPending)
        {
            return null;
        }

        if (!tunnel.HasSession)
        {
            tunnel.HangUpPending = false;
            return null;
        }

        try
        {
            // Маршруты и фильтры пересоберёт эта же сверка сразу после подготовки туннелей. Повтор ждёт разрыв целиком:
            // RAS этот сеанс уже не отпустил, и короткое ожидание лишь снова ушло бы в фон без ошибки для сверки - повтор
            // шёл бы по кругу без растущей паузы. Так отказ возвращается сверке, как до выноса ожидания из очереди;
            // очередь стоит до срока RasClient (15 с) только на этом редком пути.
            await HangUpAsync(tunnel, "повтор разрыва", cancellationToken, refreshRoutes: false, waitForRelease: true);
            return null;
        }
        catch (Exception ex) when (ex is NativeCallException or InvalidOperationException or IOException or TimeoutException)
        {
            _deps.Logger.LogWarning(ex, "Соединение {Name} снова не разорвано: повтор на следующей сверке", tunnel.Name);
            return ExceptionDispatchInfo.Capture(ex);
        }
    }

    /// <summary>Политика уже собрана и защита не снята: маршруты и фильтры имеет смысл обновлять.</summary>
    private bool ProtectionActive => Facts.Policy is not null && _state.Intent != Intent.Off;

    /// <summary>Источник сбоя сброса кеша DNS после обновления политики в журнале повторов (<see cref="RepeatedFailureLog"/>).</summary>
    private const string DnsFlushFailureSource = "сброс кеша DNS";

    private void EnsureRoutesSafe()
    {
        if (ProtectionActive)
        {
            var previousProgress = _workProgress;
            try
            {
                var timing = new ApplyTiming();
                SetProgress("Подготовка правил разделения трафика", 20);
                CompilePolicy();
                timing.Mark("политика");
                SetProgress("Применение сетевой защиты (WFP)", 25);
                EnsureProtection();
                timing.Mark("WFP");
                SetProgress("Применение маршрутов", 65);
                EnsureRoutes();
                CompletePins(applied: true);
                timing.Mark("маршруты");
                SetProgress("Настройка DNS", 85);
                // Маршруты и фильтры уже применены, посредник настроен. Сбой одного лишь сброса системного кеша DNS (служба
                // Dnscache остановлена или отказывает) - не сбой применения: иначе при устойчивом сбое каждое новое
                // закрепление считалось бы неудачным и вызывало полную сверку, которая снова падала бы на том же сбросе.
                // Сброс остаётся отложенным (_dnsFlushPending) и повторяется при следующей настройке посредника; полная
                // сверка (EnsureDns) по-прежнему сообщает о нём как о неполном применении.
                if (SetProxyConfiguration(BuildProxyConfiguration()) is { } flushFailure)
                {
                    _failures.Failure(DnsFlushFailureSource, "Кеш DNS Windows не сброшен после обновления политики; повтор при следующей настройке DNS",
                        flushFailure.SourceException, LogLevel.Warning, withStack: false);
                }
                else if (!_dnsFlushPending)
                {
                    _failures.Recovered(DnsFlushFailureSource, "Кеш DNS Windows снова сбрасывается");
                }

                timing.Mark("DNS-посредник");
                timing.ReportIfSlow(_deps.Logger, "Обновление политики и маршрутов заняло");
            }
            finally
            {
                _workProgress = previousProgress;
            }
        }
    }

    private string Fingerprint(NetSnapshot snapshot) =>
        string.Join(";", snapshot.Adapters.Where(a => a.IsUp && a.Addresses.Count > 0).OrderBy(a => a.Luid)
            .Select(a => string.Create(CultureInfo.InvariantCulture,
                $"{a.Luid}/{a.DefaultGateway}/{a.DefaultRouteMetric}/{string.Join(",", a.Addresses.Order())}/{string.Join(",", a.OnLinkPrefixes.OrderBy(p => p.ToString()))}/{string.Join(",", a.DnsServers)}/{string.Join(",", a.IsHardware || a.IsBroadbandDialUp ? _deps.Inventory.DhcpDnsServers(a.InterfaceGuid) : [])}")));

    private static List<uint> ParseAddresses(string text) =>
        text.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)
            .Select(s => Ipv4.TryParse(s, out var v) ? (uint?)v : null)
            .OfType<uint>()
            .Where(a => !SpecialRanges.Loopback.Contains(a))
            .ToList();

    private static IPEndPoint Endpoint(uint address) => new(Ipv4.ToAddress(address), 53);
}
