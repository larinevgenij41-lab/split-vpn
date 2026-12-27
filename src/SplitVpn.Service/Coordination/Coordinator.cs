using System.Collections.Concurrent;
using System.Globalization;
using Microsoft.Extensions.Logging;
using SplitVpn.Core.Geo;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Windows.Operations;

namespace SplitVpn.Service.Coordination;

/// <summary>
/// Единственный владелец системных изменений. Все события (IPC, таймер, результат дозвона, база)
/// проходят через один канал и обрабатываются последовательно; после каждого вызывается сверка
/// намерения пользователя с фактическим состоянием системы.
/// </summary>
public sealed partial class Coordinator
{
    public static readonly TimeSpan TickInterval = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan FullReconcileInterval = TimeSpan.FromSeconds(60);

    private readonly ServiceDependencies _deps;
    // Номера общие для срока жизни координатора: пересозданный профиль не принимает старый ответ.
    private int _attemptGeneration;
    private readonly GeoManager _geo;

    /// <summary>Список обхода блокировок: то же устройство, что у RU-базы, своё хранилище и настройки.</summary>
    private readonly GeoManager _bypass;

    /// <summary>Обновление самой программы: проверка выпусков, загрузка установщика, подготовка установки.</summary>
    private readonly UpdateManager _update;

    /// <summary>
    /// Настройки заменяются только целиком (запись неизменяемая), поэтому ссылка читается и вне очереди актора:
    /// запрос настроек интерфейса не ждёт долгую сверку.
    /// </summary>
    private volatile AppSettings _settings;
    private volatile string? _settingsReadError;
    private ServiceStateFile _state;

    /// <summary>Устойчивые сбои шагов тика, опроса туннелей и работ очереди: в журнал без повторов на каждом тике.</summary>
    private readonly RepeatedFailureLog _failures;

    public Coordinator(ServiceDependencies deps)
    {
        _deps = deps;
        StartClockWatch();
        _failures = new RepeatedFailureLog(deps.Logger, deps.Time);
        _wifiRecorder = new WifiIncidentRecorder(deps.WifiIncidentDirectory, deps.Time, deps.Logger);
        // Повреждённый служебный файл не мешает запуску: хранилище откладывает его копию и работает со
        // значениями по умолчанию, а находка идёт в журнал событий сразу и в предупреждения статуса — пока
        // служба не перезапущена.
        deps.CorruptFiles.Reported = file => Journal("Ошибка", file.Describe() + ". Причина: " + file.Error);
        deps.Stores.OnCorrupt = deps.CorruptFiles.Add;
        deps.DnsBackups.OnCorrupt = deps.CorruptFiles.Add;
        _settings = deps.Stores.LoadSettings(out var settingsError);
        if (deps.Stores.SettingsReadPending) { _settingsReadError = settingsError; }
        _state = deps.Stores.LoadState();
        _emergency = ReadEmergencyFlag(deps);
        _geo = new GeoManager(deps);
        _bypass = new GeoManager(deps, GeoListKind.Bypass);
        _update = new UpdateManager(deps);
    }

    internal CoordinatorFacts Facts { get; } = new();

    internal AppSettings Settings => _settings;

    internal ServiceStateFile State => _state;

    internal async Task StartupAsync(CancellationToken cancellationToken)
    {
        if (_deps.Stores.Migrated)
        {
            Journal("Сведения", _deps.Stores.PreviousSchemaBackupFailed
                ? "Настройки переведены на новую схему; копию прежнего файла сохранить не удалось, она будет сделана при первом сохранении настроек."
                : "Настройки переведены на новую схему; прежний файл сохранён как " + Path.GetFileName(_deps.Stores.PreviousSchemaBackup) + ".");
        }

        if (_emergency is not null)
        {
            // Экстренное отключение: ни настройки Wi-Fi Windows, ни автоподключения, ни сверки (Coordinator.Emergency.cs).
            StartInert();
            return;
        }

        SetProgress("Загрузка настроек и списков адресов", 0);
        // Шаги независимы: сбой одного (файл занят антивирусом) не должен до перезапуска службы оставлять
        // без RU-базы, списка обхода, итога обновления или автоподключения.
        StartupStep("загрузка RU-базы", _geo.LoadActive);
        StartupStep("загрузка списка обхода", _bypass.LoadActive);
        StartupStep("состояние обновления программы", () => _update.StartUp(this));
        StartupStep("настройка Windows для Wi-Fi", () =>
        {
            if (_deps.DisableWifiBadStateTracking())
            {
                Journal("Сведения", "В Windows отключено автоматическое переподключение Wi-Fi при ограниченной связи "
                    + @"(реестр: HKLM\SOFTWARE\Microsoft\WcmSvc, EnableBadStateTracking = 0): под защитой программы оно перезапускало "
                    + "адаптер после загрузки и рвало подключения VPN. Настройка начнёт действовать после перезагрузки Windows; "
                    + "при удалении программы прежнее значение вернётся.");
            }
        });
        // Прежняя служба могла упасть, а её движок «VPN поверх SSH» - уцелеть (Job не сработал): он держал бы
        // имя адаптера и соединение с сервером без присмотра.
        StartupStep("завершение оставшихся процессов движка SSH", () =>
        {
            if (_deps.SshTunnel.StopLeftovers() is > 0 and var stopped)
            {
                Journal("Сведения", $"Завершены процессы движка «VPN поверх SSH», оставшиеся от прежнего запуска службы: {stopped}.");
            }
        });
        if (_settingsReadError is { } error)
        {
            Journal("Ошибка", error);
            ClearProgress();
            return;
        }
        await StartConfiguredNetworkAsync(cancellationToken);
    }

    private async Task StartConfiguredNetworkAsync(CancellationToken cancellationToken)
    {
        // До первой сверки: её политика сразу содержит закрепления прежнего процесса, и их маршруты /32 и разрешения не
        // снимаются - программы со своим кешем адресов и открытые соединения не уходят мимо правила для домена. При
        // нечитаемых настройках - позже, когда они прочитаются: без правил закрепления проверить не по чему, а файл до
        // восстановления не перезаписывается.
        StartupStep("восстановление закреплений по правилам для доменов", RestorePinFile);
        StartupStep("автоподключение", ApplyAutoConnect);
        Journal("Сведения", _state.ProtectionSuspended
            ? "Служба запущена; защита приостановлена командой восстановления сети."
            : $"Служба запущена; намерение: {_state.Intent}.");
        RefreshReadSnapshot();
        Facts.ForceProtection = true;
        await ReconcileAsync(cancellationToken);
        _started = true;
        RefreshReadSnapshot();
    }

    internal async Task TickAsync(CancellationToken cancellationToken)
    {
        if (_emergency is not null)
        {
            // «Пустая» служба: ни сверки, ни проверок соединений, ни загрузки списков и обновлений.
            return;
        }

        // Часы перевели назад: сроки, заданные по прежним часам, сдвигаются раньше всех проверок этого тика.
        DetectClockJumpBack();
        var now = _deps.Time.GetUtcNow();
        // Каждый шаг тика изолирован: исключение в одном (сбой опроса RAS, чтения адаптеров) не отменяет
        // остальные, иначе одна ошибка останавливала бы и сверку, и обновление списков, и проверку выпусков.
        // Сбой шага - не изменение сети: сверка, которая проверит фактическое состояние, идёт по своей нарастающей
        // паузе (TickFailureRetryDue), а не на каждом тике, и проверки SSH он не ускоряет.
        _tickStepFailed = false;
        TrackBootTimeShift();
        if (_recoveryWritePending)
            TickStep("сохранение восстановления", () => { _deps.Stores.SaveState(_state); _recoveryWritePending = false; return false; }, cancellationToken);
        if (_settingsReadError is not null)
        {
            var loaded = _deps.Stores.LoadSettings(out var failure);
            if (_deps.Stores.SettingsReadPending)
            {
                _settingsReadError = failure;
                if (_state.Intent == Intent.Off && Facts.PartialError is not null && now >= Facts.PartialErrorRetryAt)
                    await ReconcileAsync(cancellationToken);
                return;
            }

            _settings = loaded;
            _settingsReadError = null;
            await StartConfiguredNetworkAsync(cancellationToken);
            return;
        }
        var connectionsChanged = await TickStepAsync("проверка соединений", () => MonitorConnectionsAsync(cancellationToken), cancellationToken);
        var notified = Interlocked.Exchange(ref _networkPathChanged, 0) != 0;
        var shouldReadNetwork = notified || _state.Intent != Intent.Off || now - Facts.LastForcedReconcile >= FullReconcileInterval;
        var networkChanged = shouldReadNetwork && TickStep("смена сети", DetectNetworkChange, cancellationToken);
        if (notified)
        {
            _dnsCacheNetwork = null;
            CancelServerResolutions();
            foreach (var tunnel in Facts.Tunnels.Values)
                tunnel.NextServerResolveAt = now;
        }
        networkChanged |= notified;
        var bfeRestarted = TickStep("перезапуск BFE", DetectBfeRestart, cancellationToken);
        var changed = connectionsChanged | networkChanged | bfeRestarted
            | TickStep("истёкшие закрепления", DropExpiredPins, cancellationToken);
        TickStep("сохранение закреплений", () => { SavePinFile(force: false); return false; }, cancellationToken);
        TickStep("проверка конфликтов", () => { CheckConflictsAfterNetworkChange(now); return false; }, cancellationToken);
        if (networkChanged | bfeRestarted)
        {
            // Сеть или BFE изменились: соединение SSH могло оборваться, контроль не ждёт своего срока.
            HastenSshHealth();
        }

        await TickStepAsync("адаптеры туннелей SSH", () => CheckSshAdaptersAsync(cancellationToken), cancellationToken);
        TickStep("контроль туннелей SSH", StartSshHealthChecks, cancellationToken);
        TickStep("контроль сеансов RAS", StartLinkWatch, cancellationToken);
        // Отсчёт от последней полной сверки, а не от любой: частые обычные сверки (повторы дозвона, истечение
        // закреплений) иначе откладывали бы проверку фильтров и маршрутов, изменённых извне, бесконечно.
        var periodic = now - Facts.LastForcedReconcile >= FullReconcileInterval;
        if (WifiHoldExpired(now))
        {
            Facts.ReconcilePending = true;
        }

        // После неполного применения сверка повторяется с растущей паузой (2→4→…→60 с), иначе служба
        // перебирает все фильтры BFE каждые 2 с. Изменения в сети и периодическая сверка паузу не ждут.
        var paused = Facts.PartialError is not null && now < Facts.PartialErrorRetryAt;
        var stepRetry = TickFailureRetryDue(now, paused);
        if (changed || periodic || Facts.ReconcilePending || (!paused && (Facts.PartialError is not null || stepRetry || DialDue(now) || VerifyDue(now))))
        {
            Facts.ForceProtection |= periodic;
            if (_deps.Logger.IsEnabled(LogLevel.Debug))
            {
                _deps.Logger.LogDebug("Сверка: {Reasons}", string.Join(", ", new[]
                {
                    changed ? "изменились сеть, соединения или BFE" : null,
                    periodic ? "периодическая" : null,
                    Facts.ReconcilePending ? "назначена" : null,
                    !paused && Facts.PartialError is not null ? "повтор после ошибки: " + Facts.PartialError : null,
                    !paused && stepRetry ? "сбой шага тика" : null,
                    !paused && DialDue(now) ? "пора дозвона" : null,
                    !paused && VerifyDue(now) ? "проверка туннеля" : null,
                }.OfType<string>()));
            }

            await TickStepAsync("сверка", async () => { await ReconcileAsync(cancellationToken); return false; }, cancellationToken);
        }

        await TickStepAsync("списки стран", async () => { await _geo.TickAsync(this, cancellationToken); return false; }, cancellationToken);
        await TickStepAsync("списки обхода", async () => { await _bypass.TickAsync(this, cancellationToken); return false; }, cancellationToken);
        await TickStepAsync("обновления", async () => { await _update.TickAsync(this, cancellationToken); return false; }, cancellationToken);
    }

    private void StartupStep(string name, Action step)
    {
        try
        {
            step();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _deps.Logger.LogError(ex, "Запуск службы: шаг «{Step}» не выполнен", name);
            Journal("Ошибка", $"Запуск службы: шаг «{name}» не выполнен ({ex.Message}), остальные выполнены.");
        }
    }

    private bool TickStep(string name, Func<bool> step, CancellationToken cancellationToken)
    {
        bool result;
        try
        {
            result = step();
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return TickStepFailed(name, ex);
        }

        TickStepSucceeded(name);
        return result;
    }

    private async Task<bool> TickStepAsync(string name, Func<Task<bool>> step, CancellationToken cancellationToken)
    {
        bool result;
        try
        {
            result = await step();
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return TickStepFailed(name, ex);
        }

        TickStepSucceeded(name);
        return result;
    }

    private static string TickStepSource(string name) => "тик:" + name;

    private void TickStepSucceeded(string name) =>
        _failures.Recovered(TickStepSource(name), $"Тик службы: шаг «{name}» снова выполняется");

    private bool TickStepFailed(string name, Exception ex)
    {
        // Шаг, падающий на каждом тике, пишется полностью один раз, дальше - редкой сводкой (RepeatedFailureLog).
        _failures.Failure(TickStepSource(name), $"Тик службы: сбой шага «{name}»; остальные шаги выполняются", ex);
        // Шаг мог прерваться посреди применения: следующая сверка проверит всё, а не только изменения.
        Facts.ForceProtection = true;
        // Сбой - не изменение сети и не повод сверяться на каждом тике: сверку назначает TickFailureRetryDue
        // с нарастающей паузой, а проверки SSH по сбою не ускоряются.
        _tickStepFailed = true;
        return false;
    }

    /// <summary>На этом тике упал хотя бы один шаг до решения о сверке.</summary>
    private bool _tickStepFailed;

    /// <summary>Пауза между сверками из-за сбоев шагов тика: растёт 2→4→…→60 с, сбрасывается тиком без сбоев.</summary>
    private TimeSpan _tickFailureDelay;

    private DateTimeOffset _tickFailureRetryAt;

    /// <summary>
    /// Пора ли сверке проверить фактическое состояние после сбоя шага тика. Шаг, падающий на каждом тике (снимок сети,
    /// опрос RAS), иначе запускал бы полную сверку каждые 2 с в обход паузы после ошибки. Пока идёт пауза после
    /// неполного применения (<paramref name="paused"/>), счёт не расходуется: повтор назначен самой сверкой.
    /// </summary>
    private bool TickFailureRetryDue(DateTimeOffset now, bool paused)
    {
        if (!_tickStepFailed)
        {
            _tickFailureDelay = TimeSpan.Zero;
            _tickFailureRetryAt = default;
            return false;
        }

        if (paused || now < _tickFailureRetryAt)
        {
            return false;
        }

        _tickFailureDelay = _tickFailureDelay <= TimeSpan.Zero
            ? TickInterval
            : TimeSpan.FromTicks(Math.Min(_tickFailureDelay.Ticks * 2, MaxPartialErrorDelay.Ticks));
        _tickFailureRetryAt = now + _tickFailureDelay;
        return true;
    }

    internal void Journal(string level, string text)
    {
        // Тексты событий несут сообщения шлюзов, систем и помощников: одной строкой и без управляющих символов.
        text = Core.Diagnostics.LogText.SingleLine(text);
        _deps.Journal.Add(level, text);
        _wifiRecorder?.Note(text);
        _deps.Logger.Log(level is "Ошибка" or "Предупреждение" ? LogLevel.Warning : LogLevel.Information, "{Event}", text);
    }

    /// <summary>Профили, которые служба поднимает, в порядке списка подключений (опорный — не обязательно первым).</summary>
    internal IReadOnlyList<ConnectionProfile> ActiveProfiles => _settings.ActiveProfiles;

    private RouteTarget NetworkDefault => _settings.DefaultFor(Facts.Primary);

    /// <summary>
    /// Туннель, чей DNS используется по умолчанию: первый поднятый среди несущих «остальной интернет». DNS идёт
    /// тем же путём, что и трафик: «остальной интернет» напрямую — DNS провайдера, его туннель лежит — правила
    /// обрыва. DNS чужого туннеля давал бы адреса, подобранные для другой страны или сети, и медленные сайты.
    /// Исключение — «Блокировать»: у остального трафика пути нет, а имена сайтов из правил по адресам (без правила
    /// для домена) разрешать нужно, и они разрешаются через опорный туннель, как раньше.
    /// </summary>
    internal TunnelFacts? DnsAnchor =>
        DefaultCarriers.Select(id => Facts.Tunnels.GetValueOrDefault(id)).FirstOrDefault(t => t?.Luid is not null)
        ?? (NetworkDefault.Kind == TargetKind.Block
            ? Facts.Tunnels.Values.FirstOrDefault(t => t.Luid is not null && t.Role == ProfileRole.Primary)
                ?? Facts.Tunnels.Values.FirstOrDefault(t => t.Luid is not null && t.Protocol != VpnProtocol.AnyConnect)
            : null);

    /// <summary>Профили, которым назначен «остальной интернет»: один туннель или участники группы.</summary>
    internal IReadOnlyList<Guid> DefaultCarriers => Carriers(NetworkDefault);

    /// <summary>Профили, стоящие за целью: сам туннель или участники группы в порядке предпочтения.</summary>
    internal IReadOnlyList<Guid> Carriers(RouteTarget target)
    {
        if (target.IsTunnel(out var tunnel))
        {
            return [tunnel];
        }

        return target.IsGroup(out var group) && _settings.Group(group) is { } setting ? PreferredMembers(setting) : [];
    }

    // Разрешение DNS и маршруты группы должны выбирать один и тот же туннель.
    private IReadOnlyList<Guid> PreferredMembers(TunnelGroupSetting group) =>
        group.Mode == BalanceMode.Failover
            ? group.Members.OrderByDescending(id => Facts.Tunnels.GetValueOrDefault(id)?.Verified == true)
                .ThenBy(id => Facts.Tunnels.GetValueOrDefault(id)?.Quality.Degraded == true).ToList()
            : group.Members;

    /// <summary>
    /// Годные участники групп на текущий момент: при распределении — все поднятые, при резервировании —
    /// первый готовый с учётом качества. Пустой список означает, что группа недоступна целиком.
    /// </summary>
    internal IReadOnlyList<TunnelGroup> ResolveGroups()
    {
        var groups = new List<TunnelGroup>(_settings.Groups.Count);
        foreach (var group in _settings.Groups)
        {
            var up = PreferredMembers(group).Where(id => Facts.Tunnels.GetValueOrDefault(id)?.Luid is not null);
            groups.Add(new TunnelGroup(group.Id, (group.Mode == BalanceMode.Failover ? up.Take(1) : up).ToList()));
        }

        return groups;
    }

    internal ConnectionState DeriveState()
    {
        if (_emergency is not null)
        {
            // «Пустая» служба после экстренного отключения ничего не держит: ни туннелей, ни защиты.
            return ConnectionState.Disconnected;
        }

        if (_state.ProtectionSuspended || _state.Intent != Intent.Connected)
        {
            if (Facts.PartialError is not null && !_state.ProtectionSuspended)
            {
                return ConnectionState.PartiallyApplied;
            }

            var externally = Facts.Tunnels.Values.Any(t => t.ExternallyDisconnected);
            return externally && _state.Intent == Intent.Protected ? ConnectionState.DisconnectedExternally : ConnectionState.Disconnected;
        }

        return DeriveConnectedState();
    }

    /// <summary>
    /// Общее состояние при включённом VPN — по туннелям, от которых зависит «остальной интернет»: один туннель
    /// или участники группы (достаточно одного поднятого). Если остальной интернет идёт не в VPN — по опорному.
    /// Сбой дополнительного туннеля виден в его строке и в тексте ошибки, но не превращает всё в «Ошибку».
    /// </summary>
    private ConnectionState DeriveConnectedState()
    {
        if (Facts.PartialError is not null)
        {
            return ConnectionState.PartiallyApplied;
        }

        var tunnels = EssentialTunnels();
        if (tunnels.Count == 0)
        {
            return ConnectionState.Error;
        }

        if (tunnels.Exists(t => t.IsUp))
        {
            return tunnels.Exists(t => t.Luid is not null && t.Verified) ? ConnectionState.Connected : ConnectionState.ApplyingRoutes;
        }

        // Всё, что несёт «остальной интернет», положено пользователем: никто не подключается, а трафик
        // заблокирован защитой. «Подключение» здесь было бы неправдой.
        if (tunnels.TrueForAll(t => t.Paused))
        {
            return ConnectionState.TrafficBlocked;
        }

        if (tunnels.TrueForAll(t => t.Paused || t.ExternallyDisconnected || t.BlockingError != ErrorCategory.None))
        {
            return ConnectionState.Error;
        }

        if (tunnels.Exists(t => !t.Paused && !t.ExternallyDisconnected && t.PasswordRequired && t.BlockingError == ErrorCategory.None))
        {
            return ConnectionState.PasswordRequired;
        }

        if (Facts.Primary is null)
        {
            return ConnectionState.TrafficBlocked;
        }

        return tunnels.Exists(t => t.EverConnected) ? ConnectionState.Reconnecting : ConnectionState.Connecting;
    }

    /// <summary>Туннели, определяющие общее состояние: носители «остального интернета», иначе опорный, иначе все.</summary>
    private List<TunnelFacts> EssentialTunnels()
    {
        var carriers = DefaultCarriers.Select(id => Facts.Tunnels.GetValueOrDefault(id)).OfType<TunnelFacts>().ToList();
        if (carriers.Count > 0)
        {
            return carriers;
        }

        var primary = Facts.Tunnels.Values.Where(t => t.Role == ProfileRole.Primary).ToList();
        return primary.Count > 0 ? primary : Facts.Tunnels.Values.ToList();
    }

    /// <summary>Все существующие туннели из списка положены пользователем; пустой список - нет.</summary>
    private bool AllPaused(IEnumerable<Guid> profiles)
    {
        var tunnels = profiles.Select(id => Facts.Tunnels.GetValueOrDefault(id)).OfType<TunnelFacts>().ToList();
        return tunnels.Count > 0 && tunnels.TrueForAll(t => t.Paused);
    }

    /// <summary>
    /// Трафик недоступного туннеля или группы идёт напрямую. «Разрешить всё» действует только для «остального
    /// интернета» и только при обрыве: носители, положенные пользователем, - не обрыв, их трафик заблокирован,
    /// как и назначения остальных туннелей (см. FilterPlanBuilder.IsOutage).
    /// </summary>
    private bool DirectOnOutage(Guid tunnelOrGroup) =>
        _settings.OutageMode == OutageMode.AllowAll && _state.Intent == Intent.Connected && !AllPaused(DefaultCarriers)
        && DefaultCarriers.All(id => Facts.Tunnels.GetValueOrDefault(id) is not { IsUp: true })
        && (DefaultCarriers.Contains(tunnelOrGroup) || (NetworkDefault.IsGroup(out var group) && group == tunnelOrGroup));

    internal StatusDto BuildStatus()
    {
        var geoState = _geo.StoreState;
        var error = Facts.PartialError is null && Facts.ConfigError is null
            ? Facts.Tunnels.Values.FirstOrDefault(t => t.LastErrorText is not null) : null;
        var anchor = DnsAnchor ?? Facts.Tunnels.Values.FirstOrDefault();
        return new StatusDto
        {
            Progress = CurrentProgress(ConnectionProgress()),
            ContractVersion = IpcNames.ContractVersion,
            VerboseUntilUtc = _deps.Verbose?.UntilUtc,
            // До конца первой сверки факты о туннелях ещё не собраны: вместо «Ошибки» — подготовка защиты.
            State = !_started && !_state.ProtectionSuspended && _state.Intent != Intent.Off ? ConnectionState.PreparingProtection : DeriveState(),
            Intent = _state.Intent,
            ProtectionActive = Facts.AppliedFilters.TryGetValue(Core.Protection.FilterGroup.Base, out var installed) && installed.Count > 0,
            ProtectionSuspended = _state.ProtectionSuspended,
            EmergencyOff = _emergency is not null,
            EmergencyOffSinceUtc = _emergency?.SinceUtc,
            OutageMode = _settings.OutageMode,
            DefaultTargetName = _settings.TargetName(NetworkDefault),
            GeoTargetName = _settings.TargetName(_geo.HasBase ? _settings.GeoTarget : NetworkDefault),
            Tunnels = BuildTunnelStatus(),
            AvailableGroups = _settings.Groups.Where(g => g.Members.Any(id => Facts.Tunnels.GetValueOrDefault(id) is { Verified: true, Luid: not null }))
                .Select(g => _settings.TargetName(RouteTarget.Group(g.Id))).ToList(),
            ProfileName = anchor?.Name,
            Protocol = anchor is null ? null : _settings.Profile(anchor.ProfileId)?.Protocol,
            AuthMethod = anchor is null ? null : _settings.Profile(anchor.ProfileId)?.AuthMethod,
            PrimaryAdapterName = Facts.Primary?.Name,
            PrimaryAdapterId = Facts.Primary?.InterfaceGuid,
            PrimaryGateway = Facts.Primary?.DefaultGateway,
            VpnAddress = anchor?.Adapter is { Addresses.Count: > 0 } adapter ? Ipv4.Format(adapter.Addresses[0]) : null,
            TunnelAddress = anchor?.Adapter?.Name,
            ServerAddress = anchor?.Ssh is { } ssh ? Ipv4.Format(ssh.ServerAddress) : string.Join(", ", (anchor is null ? [] : OpenServerAddresses(anchor)).Select(Ipv4.Format)),
            SessionStartedUtc = anchor?.SessionStartedUtc,
            BytesSent = (ulong)Facts.Tunnels.Values.Sum(t => (long)(t.Statistics?.BytesSent ?? 0)),
            BytesReceived = (ulong)Facts.Tunnels.Values.Sum(t => (long)(t.Statistics?.BytesReceived ?? 0)),
            ErrorCategory = error is null ? ErrorCategory.None : error.BlockingError != ErrorCategory.None ? error.BlockingError : error.LastErrorCategory,
            ErrorText = Facts.PartialError ?? _settingsReadError ?? Facts.ConfigError ?? error?.LastErrorText,
            ErrorCode = error?.LastErrorCode,
            // Расшифровка — того же туннеля, чей текст ошибки показан: у сбоя применения и настроек её нет.
            ErrorHelp = Facts.PartialError is null && Facts.ConfigError is null ? FirstTunnelHelp() : null,
            DnsViaProvider = Facts.DnsMode == Windows.Dns.DnsProxyMode.DirectAllowed,
            Ipv6Restricted = Facts.AppliedFilters.ContainsKey(Core.Protection.FilterGroup.Base),
            GeoRevision = _geo.ActiveRevision?.Id,
            GeoDownloadedUtc = _geo.ActiveRevision?.DownloadedUtc,
            GeoV4Count = _geo.ActiveRevision?.V4Count ?? 0,
            GeoV6Count = _geo.ActiveRevision?.V6Count ?? 0,
            GeoPendingRevision = geoState.Pending,
            GeoPendingReason = geoState.PendingReason,
            GeoLastCheckUtc = geoState.LastCheckUtc,
            GeoNextCheckUtc = geoState.NextCheckUtc,
            GeoLastResult = geoState.LastResult,
            GeoSkippedCount = geoState.Skipped.Count,
            Bypass = BuildListStatus(_bypass),
            Update = _update.BuildStatus(),
            Warnings = BuildWarnings(),
        };
    }

    private List<TunnelStatusDto> BuildTunnelStatus()
    {
        var carriers = DefaultCarriers;
        return ActiveProfiles
            .Where(profile => Facts.Tunnels.ContainsKey(profile.Id))
            .Select(profile => BuildTunnelStatus(profile, Facts.Tunnels[profile.Id], carriers))
            .ToList();
    }

    private TunnelStatusDto BuildTunnelStatus(ConnectionProfile profile, TunnelFacts tunnel, IReadOnlyList<Guid> carriers) =>
        new()
        {
            ProfileId = tunnel.ProfileId,
            Name = tunnel.Name,
            Role = tunnel.Role,
            // Протокол и способ входа — из профиля: иначе у AnyConnect в отчёте и CLI стоял бы SSTP.
            Protocol = profile.Protocol,
            AuthMethod = profile.AuthMethod,
            State = TunnelState(tunnel),
            IsAnchor = carriers.Contains(tunnel.ProfileId),
            Paused = tunnel.Paused,
            VpnAddress = tunnel.Adapter is { Addresses.Count: > 0 } a ? Ipv4.Format(a.Addresses[0]) : null,
            AdapterName = tunnel.Adapter?.Name,
            ServerAddress = tunnel.Ssh is { } ssh ? Ipv4.Format(ssh.ServerAddress) : string.Join(", ", OpenServerAddresses(tunnel).Select(Ipv4.Format)),
            SessionStartedUtc = tunnel.SessionStartedUtc,
            BytesSent = tunnel.Statistics?.BytesSent ?? 0,
            BytesReceived = tunnel.Statistics?.BytesReceived ?? 0,
            Quality = tunnel.Quality.Last,
            ErrorCategory = tunnel.BlockingError != ErrorCategory.None ? tunnel.BlockingError : tunnel.LastErrorCategory,
            ErrorText = tunnel.LastErrorText,
            ErrorCode = tunnel.LastErrorCode,
            ErrorHelp = ErrorHelp(profile, tunnel),
            ServerCertificate = BoundCertificate(tunnel.ServerCertificate),
            SignIn = SignInPromptOf(tunnel),
            ServerNetworks = ServerNetworksOf(tunnel),
        };

    private ConnectionState TunnelState(TunnelFacts tunnel)
    {
        if (_state.ProtectionSuspended || _state.Intent != Intent.Connected)
        {
            return tunnel.ExternallyDisconnected && _state.Intent == Intent.Protected
                ? ConnectionState.DisconnectedExternally
                : ConnectionState.Disconnected;
        }

        // Положенный туннель не подключается и не чинится: показывать «Подключение» или прежнюю ошибку — врать.
        if (tunnel.Paused)
        {
            return ConnectionState.Disconnected;
        }

        if (tunnel.BlockingError != ErrorCategory.None)
        {
            return ConnectionState.Error;
        }

        if (tunnel.ExternallyDisconnected)
        {
            return ConnectionState.DisconnectedExternally;
        }

        if (tunnel.PasswordRequired)
        {
            return ConnectionState.PasswordRequired;
        }

        if (tunnel.IsUp)
        {
            return tunnel.Luid is not null && tunnel.Verified ? ConnectionState.Connected : ConnectionState.ApplyingRoutes;
        }

        if (Facts.Primary is null)
        {
            return ConnectionState.TrafficBlocked;
        }

        return tunnel.EverConnected ? ConnectionState.Reconnecting : ConnectionState.Connecting;
    }

    private List<StatusWarning> BuildWarnings()
    {
        var warnings = new List<StatusWarning>();
        foreach (var file in _deps.CorruptFiles.All)
        {
            warnings.Add(new StatusWarning("data-corrupt", file.Describe(), null));
        }

        if (!_geo.HasBase)
        {
            warnings.Add(new StatusWarning("no-geo", "RU-база не загружена: российские адреса идут туда же, куда остальной интернет.", "geo-update"));
        }

        if (_state is { Intent: Intent.Connected, ProtectionSuspended: false }
            && ActiveProfiles.Select(p => Facts.Tunnels.GetValueOrDefault(p.Id)).FirstOrDefault(t => t is { PasswordRequired: true, BlockingError: ErrorCategory.None, Paused: false }) is { } waiting)
        {
            // Не поднято ни одно подключение, несущее «Остальной интернет» (DnsAnchor пуст), а прямой DNS не разрешён:
            // защита при обрыве блокирует DNS и трафик, и страница входа не откроется.
            // Об этом нужно сказать сразу — иначе вход выглядит просто сломанным.
            var blockedByOutage = waiting.Protocol == VpnProtocol.AnyConnect && Facts.DnsMode == Windows.Dns.DnsProxyMode.Offline;
            warnings.Add(waiting.Protocol == VpnProtocol.AnyConnect
                ? new StatusWarning("sign-in-required", $"Требуется вход в «{waiting.Name}»."
                    + (blockedByOutage
                        ? " Подключение, через которое идёт «Остальной интернет», не поднято, и защита при обрыве блокирует DNS и остальной трафик: страница входа может не открыться."
                            + " Поднимите это подключение, снимите защиту или включите «DNS напрямую при обрыве» в «Защите и DNS»."
                        : ""), "sign-in")
                : new StatusWarning("password-required", $"Требуется пароль для «{waiting.Name}».", "enter-password"));
        }

        if (Facts.RussianTargetUnreachable && _state is { Intent: Intent.Connected, ProtectionSuspended: false })
        {
            warnings.Add(new StatusWarning("russian-target-direct",
                $"Российская контрольная цель {_settings.CheckTargets.Russian} недоступна напрямую: проверьте прямой доступ у провайдера — туннель при этом работает.", null));
        }

        if (Facts.PinnedAdapterMissing && _state.Intent == Intent.Connected)
        {
            warnings.Add(Facts.PinnedAdapterOffline is { } offline
                ? new StatusWarning("pinned-adapter-offline",
                    $"Ждём подключения закреплённого адаптера «{offline}» к сети: VPN поднимется, когда он подключится. До этого трафик заблокирован.", null)
                : new StatusWarning("pinned-adapter-missing",
                    (Facts.PinnedAdapterDisconnected is { } disconnected
                        ? $"Закреплённый основной адаптер «{disconnected}» не подключён к сети (выключен или без кабеля): VPN не поднимается, трафик заблокирован."
                        : "Закреплённый основной адаптер не найден (например, после сброса сети Windows): VPN не поднимается, трафик заблокирован.")
                    + " Выберите адаптер заново в настройках подключения или включите переход на другой адаптер.", null));
        }

        if (_geo.StoreState is { Pending: not null } geoState)
        {
            warnings.Add(new StatusWarning("geo-pending", "Новая RU-база ждёт подтверждения: " + geoState.PendingReason, "geo-review"));
        }

        foreach (var (adapter, prefix, overlay) in Facts.Conflicts)
        {
            warnings.Add(new StatusWarning("public-onlink", PublicOnLinkText(adapter, prefix, overlay, adapter == Facts.Primary?.Name), null));
        }

        warnings.AddRange(OnLinkRuleWarnings());
        warnings.AddRange(RejectedPinWarnings());
        warnings.AddRange(SkippedSettingsWarnings());

        if (_state is { Intent: Intent.Connected, ProtectionSuspended: false })
        {
            warnings.AddRange(GroupWarnings());
            warnings.AddRange(PausedWarnings());
            warnings.AddRange(GatewayNetworkWarnings());
        }

        warnings.AddRange(BypassWarnings());
        warnings.AddRange(UpdateWarnings());
        warnings.AddRange(CertificateWarnings());
        warnings.AddRange(Facts.ConflictWarnings);
        if (!_state.ProtectionSuspended && _state.Intent != Intent.Off)
        {
            warnings.Add(new StatusWarning("ipv6-restricted", "IPv6 ограничен: публичный IPv6 блокируется, пока включена защита.", null));
        }
        return BoundWarnings(warnings);
    }

    /// <summary>
    /// Текст предупреждения о публичной сети адаптера. Совет «доверять адаптеру» - только виртуальной сети: доверие
    /// хранится по GUID навсегда, доверенный адаптер не может стать основным, а любая будущая чужая сеть на той же карте
    /// стала бы локальной. Правило «Напрямую» - только для сети основного адаптера и только с оговоркой про общественные
    /// сети (в них это правило вывело бы сеть точки доступа из VPN); показывается сама сеть адаптера, не шире.
    /// </summary>
    internal static string PublicOnLinkText(string adapter, Ipv4Cidr prefix, bool overlay, bool primary)
    {
        var text = $"Интерфейс «{adapter}» в сети с публичными адресами {prefix}: локальной она не считается, устройства в ней "
            + "доступны только по правилу маршрутизации (локальным остаётся лишь маршрутизатор сети).";
        if (overlay)
        {
            return text + " Если это ваша виртуальная сеть, отметьте адаптер в списке «Доверенные адаптеры» на странице «Защита и DNS».";
        }

        return primary
            ? text + $" Если это сеть вашего провайдера, офиса или учебного заведения и её узлы нужны напрямую, добавьте правило {prefix} → «Напрямую»; "
                + "в общественной сети (кафе, гостиница, аэропорт) не добавляйте его."
            : text;
    }

    /// <summary>Сколько предупреждений одного вида попадает в состояние; о прочих — одна строка.</summary>
    internal const int MaxWarningsPerCode = 20;

    /// <summary>Длина текста предупреждения в состоянии: в него попадают имена чужих подключений, адаптеров и правил.</summary>
    internal const int MaxWarningText = 2000;

    /// <summary>
    /// Предупреждения в пределах: часть их растёт от внешних данных (чужие подключения телефонной книги, сети адаптеров,
    /// правила на сети адаптеров), а состояние передаётся каждые полторы секунды одним кадром канала. Порядок сохраняется.
    /// </summary>
    internal static List<StatusWarning> BoundWarnings(List<StatusWarning> warnings)
    {
        var perCode = new Dictionary<string, int>(StringComparer.Ordinal);
        var bounded = new List<StatusWarning>(warnings.Count);
        var dropped = 0;
        foreach (var warning in warnings)
        {
            var seen = perCode[warning.Code] = perCode.GetValueOrDefault(warning.Code) + 1;
            if (seen > MaxWarningsPerCode)
            {
                dropped++;
                continue;
            }

            bounded.Add(warning.Text.Length > MaxWarningText ? warning with { Text = warning.Text[..MaxWarningText] + "…" } : warning);
        }

        if (dropped > 0)
        {
            bounded.Add(new StatusWarning("warnings-truncated", string.Create(CultureInfo.InvariantCulture,
                $"Ещё предупреждений: {dropped} — они повторяют показанные. Подробности — в журнале службы."), null));
        }

        return bounded;
    }

    /// <summary>Сколько имён и адресов сертификата сервера попадает в состояние: их число задаёт сервер.</summary>
    internal const int MaxCertificateItems = 64;

    private static ServerCertificateFacts? BoundCertificate(ServerCertificateFacts? certificate) =>
        certificate is null || (certificate.Names.Count <= MaxCertificateItems && certificate.RevocationUrls.Count <= MaxCertificateItems
            && certificate.RevocationHosts.Count <= MaxCertificateItems && certificate.IssuerHosts.Count <= MaxCertificateItems)
            ? certificate
            : certificate with
            {
                Names = [.. certificate.Names.Take(MaxCertificateItems)],
                RevocationUrls = [.. certificate.RevocationUrls.Take(MaxCertificateItems)],
                RevocationHosts = [.. certificate.RevocationHosts.Take(MaxCertificateItems)],
                IssuerHosts = [.. certificate.IssuerHosts.Take(MaxCertificateItems)],
            };

    /// <summary>
    /// Правило на сеть своего адаптера молча не действует: её адреса остаются в локальной сети. Так бывает,
    /// когда удалённая сеть за VPN совпадает с домашней — человек должен узнать об этом из программы.
    /// </summary>
    private AppSettings? _rulesSettings;
    private (IReadOnlyList<UserRule> Rules, IReadOnlyList<string> Errors) _parsedRules;
    private (IReadOnlyList<UserRule> Rules, IReadOnlyList<string> Errors) ParsedRules()
    {
        if (!ReferenceEquals(_settings, _rulesSettings))
        {
            _parsedRules = SettingsSerializer.ParseRules(_settings.Rules, _settings.RoutingFolders);
            _rulesSettings = _settings;
        }
        return _parsedRules;
    }

    private IEnumerable<StatusWarning> OnLinkRuleWarnings()
    {
        var onLink = RangeSet.From(OnLinkPrefixes());
        if (onLink.Count == 0)
        {
            yield break;
        }

        // Неразобранные правила здесь не нужны: о них говорит SkippedSettingsWarnings.
        var (rules, _) = ParsedRules();
        foreach (var rule in rules.Where(r => r.Target.Kind != TargetKind.Direct && onLink.Overlaps(r.Cidr.ToRange())))
        {
            yield return new StatusWarning("rule-onlink",
                $"Правило {rule.Cidr} пересекается с сетью своего адаптера: для её адресов правило не действует, они остаются в локальной сети.", null);
        }
    }

    /// <summary>О каких пропущенных записях настроек уже сказано в журнале: сверка идёт каждые 60 с, запись — одна.</summary>
    private readonly ConcurrentDictionary<string, bool> _reportedSkippedSettings = new(StringComparer.Ordinal);

    /// <summary>
    /// Записи настроек, которые служба не разобрала (например, адрес с ведущими нулями после ужесточения
    /// разбора IPv4), пропускаются, а не роняют сверку: остальная политика продолжает действовать.
    /// </summary>
    private IEnumerable<string> SkippedSettings()
    {
        var (_, errors) = ParsedRules();
        foreach (var error in errors)
        {
            yield return "Правило пропущено: " + error;
        }

        foreach (var text in _settings.UpstreamDns.Where(text => !Ipv4.TryParse(text, out _)))
        {
            yield return $"Адрес DNS через VPN «{text}» не разобран и пропущен.";
        }
    }

    private IEnumerable<StatusWarning> SkippedSettingsWarnings() =>
        SkippedSettings().Select(text => new StatusWarning("settings-skipped", text, null));

    /// <summary>Пропущенные записи настроек — в журнал, о каждой однократно.</summary>
    private void ReportSkippedSettings()
    {
        var current = SkippedSettings().ToHashSet(StringComparer.Ordinal);
        foreach (var old in _reportedSkippedSettings.Keys.Where(key => !current.Contains(key))) _reportedSkippedSettings.TryRemove(old, out _);
        foreach (var text in current)
        {
            if (_reportedSkippedSettings.TryAdd(text, true))
            {
                Journal("Предупреждение", text);
            }
        }
    }

    /// <summary>Адреса DNS через VPN из настроек; неразобранные пропускаются (о них — ReportSkippedSettings).</summary>
    private List<uint> UpstreamDnsAddresses()
    {
        var result = new List<uint>(_settings.UpstreamDns.Count);
        foreach (var text in _settings.UpstreamDns)
        {
            if (Ipv4.TryParse(text, out var address))
            {
                result.Add(address);
            }
        }

        return result;
    }

    /// <summary>
    /// Туннели, положенные пользователем. Про носителя «остального интернета» говорится отдельно: его отключение
    /// оставляет без интернета вообще, и человек должен понимать, что это сделал он, а не поломка.
    /// </summary>
    private IEnumerable<StatusWarning> PausedWarnings()
    {
        var carriers = DefaultCarriers;
        foreach (var tunnel in ActiveProfiles.Select(p => Facts.Tunnels.GetValueOrDefault(p.Id)).OfType<TunnelFacts>().Where(t => t.Paused))
        {
            yield return new StatusWarning("tunnel-paused",
                $"Подключение «{tunnel.Name}» отключено вами: назначенный ему трафик заблокирован."
                + (carriers.Contains(tunnel.ProfileId) && AllPaused(carriers) ? " Остальной интернет не работает, пока вы не включите его обратно." : ""),
                null);
        }
    }

    /// <summary>
    /// Группы, в которых поднята не вся команда: сколько доступно и что стало с трафиком. Группа без живых
    /// участников — отдельный текст: её трафик заблокирован (или идёт напрямую при «Разрешить всё»).
    /// </summary>
    private IEnumerable<StatusWarning> GroupWarnings()
    {
        foreach (var group in _settings.Groups.Where(g => g.Members.Count > 0))
        {
            var up = group.Members.Count(id => Facts.Tunnels.GetValueOrDefault(id)?.Luid is not null);
            if (group.Mode == BalanceMode.Failover && up > 1)
            {
                var first = group.Members.Select(id => Facts.Tunnels.GetValueOrDefault(id)).First(t => t?.Luid is not null)!;
                var selected = PreferredMembers(group).Select(id => Facts.Tunnels.GetValueOrDefault(id)).First(t => t?.Luid is not null)!;
                if (first != selected && first.Quality.Degraded)
                {
                    yield return new StatusWarning("group-quality",
                        $"В группе «{group.Name}» выбран резерв «{selected.Name}». Через «{first.Name}» не прошли контрольные проверки.", null);
                    continue;
                }
            }
            if (up == group.Members.Count)
            {
                continue;
            }

            var outcome = up == 0
                ? DirectOnOutage(group.Id) ? "её трафик идёт напрямую." : "её трафик заблокирован до переподключения."
                : group.Mode == BalanceMode.Distribute ? "нагрузка перераспределена."
                : Facts.Tunnels.GetValueOrDefault(group.Members[0])?.Luid is not null ? "резервное подключение недоступно." : "трафик идёт через резервное подключение.";
            yield return new StatusWarning("group-degraded",
                string.Create(CultureInfo.InvariantCulture, $"В группе «{group.Name}» доступно {up} из {group.Members.Count}: {outcome}"), null);
        }
    }

    /// <summary>
    /// Кому-то пора дозваниваться. Туннели, которым дозвон сейчас запрещён, исключены намеренно: у них
    /// <c>NextDialAt</c> в прошлом навсегда, и без этого тик гонял бы полную сверку каждые две секунды, пока
    /// пользователь не вмешается. Это положенный туннель, туннель с блокирующей ошибкой (пароль, сертификат) или
    /// без сохранённого пароля (отказ по сертификату сервера - только до срока его повтора), а также любой туннель без основного адаптера. Снятие каждого запрета само
    /// назначает сверку: команда пользователя применяется, новый адаптер замечается как изменение сети.
    /// Туннель SSH, чей адаптер ещё готовится (до 30 с), тоже ждёт: завершение подготовки назначает сверку само.
    /// Так же туннель, чей прежний сеанс RAS ещё отпускается в фоне (<see cref="IsReleasing(Guid)"/>): событие завершения
    /// приходит всегда (успех, отказ или исключение ожидания) и само назначает сверку.
    /// </summary>
    private bool DialDue(DateTimeOffset now) =>
        _state.Intent == Intent.Connected && !Facts.ProfileTestRunning && Facts.Primary is not null && !WifiDialHeld(now)
        && Facts.Tunnels.Values.Any(t => (VpnProtocols.UsesRas(t.Protocol) ? t.Connection is null : t.Protocol is VpnProtocol.SshVpn or VpnProtocol.WireGuard && t.Ssh is null)
            && !t.Dialing && !t.Paused && !t.ExternallyDisconnected && now >= t.NextDialAt && !SshInterfacePreparing(t) && !IsReleasing(t.ProfileId)
            && (t.BlockingError == ErrorCategory.None || CertificateRetryDue(t, now)) && !t.PasswordRequired
            && (t.ServerAddresses.Count > 0 || (!t.ServerResolving && now >= t.NextServerResolveAt)));

    /// <summary>
    /// Туннель поднят, но ещё не проверен, и подошёл срок следующей пробы. Дозвона такому туннелю не нужно,
    /// поэтому <see cref="DialDue"/> его не видит — без отдельного условия пауза между пробами не кончалась бы.
    /// Как и в <see cref="DialDue"/>, без основного адаптера проба не запускается (<see cref="StartVerify"/>) и срок
    /// не сдвигается: тик гонял бы полную сверку каждые две секунды. Появление адаптера — изменение сети, оно само
    /// назначает сверку. Сеанс, ждущий повтора разрыва, не проверяется: разрыв повторяет сверка по своей паузе.
    /// </summary>
    private bool VerifyDue(DateTimeOffset now) =>
        _state.Intent == Intent.Connected && !Facts.ProfileTestRunning && Facts.Primary is not null
        && Facts.Tunnels.Values.Any(t => t.Luid is not null && !t.Verified && !t.Verifying && !t.HangUpPending && now >= t.NextVerifyAt);

    private static readonly TimeSpan AutoConnectBootWindow = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan ConflictCheckInterval = TimeSpan.FromMinutes(5);

    /// <summary>Проверка конфликтов, идущая дольше, считается зависшей и не мешает запустить новую.</summary>
    internal static readonly TimeSpan ConflictCheckTimeout = TimeSpan.FromSeconds(60);

    /// <summary>Разброс, с которым совпадают два замера времени загрузки: часы системы могут подвести их за 10 минут окна.</summary>
    private static readonly TimeSpan BootTimeTolerance = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Автоподключение при запуске Windows: только сразу после загрузки (перезапуск службы намерение не меняет),
    /// один раз за загрузку, только с сохранёнными паролями и не после команды восстановления сети.
    /// </summary>
    private void ApplyAutoConnect()
    {
        var profiles = _settings.ActiveProfiles;
        if (_settings.AutoConnect && _state.Intent == Intent.Connected && _deps.SystemUptime() < AutoConnectBootWindow)
        {
            var currentBoot = BootTime();
            if (!AppliedInThisBoot(currentBoot))
            {
                _state = WithBootMark(_state, currentBoot);
                _deps.Stores.SaveState(_state);
            }
            return;
        }

        var eligible = _settings.AutoConnect && !_state.ProtectionSuspended && _state.Intent != Intent.Connected
            && _deps.SystemUptime() < AutoConnectBootWindow
            && profiles.Count > 0
            // Сохранён ли секрет, а не читается ли он сейчас: при загрузке Windows DPAPI или LSA могут быть ещё не
            // готовы, а автоподключение решается один раз. Нечитаемый пока секрет дозвон повторит по своей паузе.
            // Contains идёт первым: он пробует расшифровать и откладывает значение, которое не расшифруется никогда
            // (зашифровано на другом компьютере или под другой учётной записью). После него IsStored пропускает только
            // временный сбой - иначе автоподключение уводило бы в «нужен пароль» за kill switch.
            && profiles.All(p => !VpnProtocols.NeedsPassword(p.AuthMethod)
                || (p.SavePassword && (_deps.Secrets.Contains(p.Id) || _deps.Secrets.IsStored(p.Id))))
            && profiles.All(p => !VpnProtocols.NeedsPreSharedKey(p)
                || _deps.Secrets.Contains(p.Id, SecretKind.PreSharedKey) || _deps.Secrets.IsStored(p.Id, SecretKind.PreSharedKey))
            && profiles.All(p => !VpnProtocols.NeedsSshKey(p)
                || _deps.Secrets.Contains(p.Id, SecretKind.SshPrivateKey) || _deps.Secrets.IsStored(p.Id, SecretKind.SshPrivateKey));
        if (!eligible)
        {
            return;
        }

        // Автоподключение применяется один раз за загрузку: иначе перезапуск службы в первые 10 минут после
        // включения компьютера отменил бы команду «Отключить», которую пользователь только что дал.
        var boot = BootTime();
        if (AppliedInThisBoot(boot))
        {
            return;
        }

        _state = WithBootMark(_state with { Intent = Intent.Connected }, boot);
        _deps.Stores.SaveState(_state);
        Journal("Сведения", "Автоподключение при запуске Windows.");
    }

    /// <summary>
    /// Отметка автоподключения относится к текущей загрузке Windows. Если идентификатор загрузки записан вместе с
    /// этой отметкой и доступен сейчас, решает он: от настенных часов он не зависит. Иначе — прежнее сравнение
    /// времени загрузки с допуском <see cref="BootTimeTolerance"/>.
    /// </summary>
    private bool AppliedInThisBoot(DateTimeOffset currentBoot)
    {
        if (_state.AutoConnectBootUtc is not { } applied)
        {
            return false;
        }

        if (_state.AutoConnectBootId is { } savedId && _state.AutoConnectBootIdUtc == applied && CurrentBootId() is { } currentId)
        {
            return string.Equals(savedId, currentId, StringComparison.Ordinal);
        }

        return (currentBoot - applied).Duration() <= BootTimeTolerance;
    }

    /// <summary>Отметка автоподключения для этой загрузки: время загрузки и, если доступен, её идентификатор.</summary>
    private ServiceStateFile WithBootMark(ServiceStateFile state, DateTimeOffset boot)
    {
        var id = CurrentBootId();
        return state with { AutoConnectBootUtc = boot, AutoConnectBootId = id, AutoConnectBootIdUtc = id is null ? null : boot };
    }

    private string? CurrentBootId()
    {
        try
        {
            return _deps.BootId() is { Length: > 0 } id ? id : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return null;
        }
    }

    /// <summary>Время загрузки, которое служба видела на прошлом тике; null - не отслеживается (окно автоподключения прошло).</summary>
    private DateTimeOffset? _observedBootUtc;

    /// <summary>
    /// Время загрузки здесь - настенное время минус время работы системы, и поправка часов Windows после загрузки
    /// сдвигает его на величину поправки. Тот же сеанс Windows после перезапуска службы выглядел бы новой загрузкой, и
    /// автоподключение отменило бы команду «Отключить». Пока служба работает в окне автоподключения, она замечает такой
    /// сдвиг (в любую сторону) и переписывает отметку применённого автоподключения на новое время загрузки. Поправку,
    /// пришедшую, пока служба не работала, покрывает идентификатор загрузки (<see cref="AppliedInThisBoot"/>); без
    /// него остаётся только это отслеживание.
    /// </summary>
    private void TrackBootTimeShift()
    {
        if (!_settings.AutoConnect || _deps.SystemUptime() >= AutoConnectBootWindow)
        {
            _observedBootUtc = null;
            return;
        }

        var current = BootTime();
        var previous = _observedBootUtc;
        _observedBootUtc = current;
        if (previous is not { } seen || (current - seen).Duration() <= BootTimeTolerance
            || _state.AutoConnectBootUtc is not { } applied || (applied - seen).Duration() > BootTimeTolerance)
        {
            return;
        }

        // Отметка относилась к этой же загрузке по прежним часам: переносим её на время загрузки по новым
        // (идентификатор загрузки тот же и остаётся при отметке).
        var updated = WithBootMark(_state, current);
        try
        {
            _deps.Stores.SaveState(updated);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Запись повторит тик (_recoveryWritePending); до неё отметка живёт в памяти.
            _recoveryWritePending = true;
            _deps.Logger.LogWarning(ex, "Отметка автоподключения после поправки часов не записана: повтор на следующем тике");
        }

        _state = updated;
        _deps.Logger.LogInformation("Часы Windows поправлены: время загрузки по ним {Previous:O} → {Current:O}, отметка автоподключения перенесена", seen, current);
    }

    /// <summary>Время загрузки системы, округлённое до минуты: признак текущей загрузки в файле состояния.</summary>
    private DateTimeOffset BootTime()
    {
        var boot = _deps.Time.GetUtcNow() - _deps.SystemUptime();
        return new DateTimeOffset(boot.UtcDateTime.AddTicks(-(boot.UtcDateTime.Ticks % TimeSpan.TicksPerMinute)), TimeSpan.Zero);
    }

    /// <summary>
    /// Детектор конфликтов раз в 5 минут; новые конфликты — в журнал событий. Неудачная проверка туннеля
    /// запускает его сразу (force): иначе причина — чужое VPN-подключение — появлялась бы через несколько минут
    /// после начала цикла переподключений. Детектор перечисляет все фильтры WFP и маршруты системы (сотни
    /// миллисекунд), поэтому работает в фоновой задаче, а очередь актора получает только результат.
    /// </summary>
    private bool CheckConflicts(DateTimeOffset now, bool force = false)
    {
        if (Facts.ConflictCheckRunning && now - Facts.ConflictCheckStartedUtc >= ConflictCheckTimeout)
        {
            // Детектор читает телефонные книги других пользователей Windows: открытие файла, на котором другой процесс
            // держит oplock, ждёт его снятия без предела. Зависшая проверка бросается: её поздний результат
            // отбрасывается по номеру, а разрывать чужие подключения по своему старому снимку она уже не может.
            Facts.ConflictCheckRunning = false;
            Volatile.Write(ref _currentConflictCheck, ++Facts.ConflictCheckGeneration);
            _conflictDetectorStuck = true;
            _deps.Logger.LogWarning("Детектор конфликтов не ответил за {Seconds} с; проверка брошена, новая не начнётся, пока она не завершится",
                (int)ConflictCheckTimeout.TotalSeconds);
        }

        if (_conflictDetectorStuck)
        {
            // Новая проверка заняла бы ещё один поток пула и, скорее всего, зависла бы на том же файле: потоков без предела.
            if (_conflictTask is { IsCompleted: false })
            {
                return false;
            }

            _conflictDetectorStuck = false;
            _deps.Logger.LogInformation("Брошенная проверка конфликтов завершилась; проверки возобновляются");
        }

        if (Facts.ConflictCheckRunning || (!force && now - Facts.LastConflictCheck < ConflictCheckInterval))
        {
            return false;
        }

        Facts.LastConflictCheck = now;
        // В фоновую задачу уходят только значения: Facts принадлежат очереди актора.
        var tunnels = Facts.Tunnels.Values
            .Where(t => t.Luid is not null)
            .Select(t => new Windows.Diagnostics.ConflictTunnel(t.Luid!.Value, t.Name))
            .ToList();
        var servers = ConflictServers();
        var resolver = ConflictResolver();
        // Признак ставится, когда входные данные собраны: сбой их сборки (файл копии DNS занят) иначе оставил бы
        // его навсегда, и проверка конфликтов не шла бы до перезапуска службы.
        Facts.ConflictCheckRunning = true;
        Facts.ConflictCheckStartedUtc = now;
        var generation = ++Facts.ConflictCheckGeneration;
        Volatile.Write(ref _currentConflictCheck, generation);
        var inputs = new Windows.Diagnostics.ConflictInputs(tunnels, servers, resolver, () => ConflictCheckStillCurrent(generation));
        var detect = _deps.DetectConflicts;
        _conflictTask = Task.Run(async () =>
        {
            IReadOnlyList<StatusWarning>? found = null;
            try
            {
                found = detect(inputs);
            }
            catch (Exception ex)
            {
                // Любой сбой детектора — просто непроверенные конфликты: очередь обязана получить ответ,
                // иначе флаг работы не снимется и детектор больше не запустится.
                _deps.Logger.LogWarning(ex, "Детектор конфликтов недоступен");
            }

            await EnqueueAsync("Conflicts", () =>
            {
                OnConflictsDetected(found, generation);
                return Task.CompletedTask;
            });
        });
        return true;
    }

    /// <summary>Задача последней запущенной проверки конфликтов: брошенная, пока не завершилась, не пускает новую.</summary>
    private Task? _conflictTask;

    /// <summary>Последняя проверка брошена по пределу и ещё может работать.</summary>
    private bool _conflictDetectorStuck;

    /// <summary>Номер проверки, которой ещё можно разрывать чужие подключения; читается из фоновой задачи детектора.</summary>
    private int _currentConflictCheck;

    /// <summary>
    /// Проверка не брошена и не сменилась новой, а служба по-прежнему держит свои подключения: иначе разрыв по снимку,
    /// снятому до отключения VPN или до брошенного ожидания, оборвал бы подключение, которое пользователю уже разрешено.
    /// Вызывается из фоновой задачи: состояние читается одной ссылкой, без Facts.
    /// </summary>
    private bool ConflictCheckStillCurrent(int generation) =>
        Volatile.Read(ref _currentConflictCheck) == generation
        && Volatile.Read(ref _state) is { Intent: Intent.Connected, ProtectionSuspended: false };

    /// <summary>Не чаще этого детектор запускается по уведомлениям о смене сети.</summary>
    internal static readonly TimeSpan NetworkChangeConflictCheckInterval = TimeSpan.FromSeconds(10);

    /// <summary>Сколько детектор ждёт разрешения одного имени сервера.</summary>
    private static readonly TimeSpan ConflictResolveTimeout = TimeSpan.FromSeconds(2);

    /// <summary>
    /// Чужое VPN-подключение Windows поднимает свой интерфейс, и об этом приходит уведомление о смене сети.
    /// Детектор по нему запускается сразу (не чаще раза в 10 с), а не через 5 минут обычного интервала:
    /// иначе подключение Windows к тому же серверу минутами рвало бы связь без объяснения. Запрос, который
    /// не удалось выполнить сейчас (детектор уже работает или 10 с не прошли), ждёт следующего тика.
    /// </summary>
    private void CheckConflictsAfterNetworkChange(DateTimeOffset now)
    {
        if (Interlocked.Exchange(ref _conflictCheckRequested, 0) == 0)
        {
            CheckConflicts(now);
            return;
        }

        var due = now - Facts.LastConflictCheck >= NetworkChangeConflictCheckInterval;
        if (!CheckConflicts(now, force: due))
        {
            Volatile.Write(ref _conflictCheckRequested, 1);
        }
    }

    /// <summary>
    /// Серверы подключений службы: имя узла из профиля и адреса, в которые он разрешился. Чужое подключение
    /// Windows к серверу разрывается, только пока служба держит своё подключение к нему поднятым: при намерении
    /// «Отключено» или положенном пользователем подключении к серверу можно подключиться средствами Windows.
    /// </summary>
    internal List<Windows.Diagnostics.ConflictServer> ConflictServers()
    {
        var holdsTunnels = _state is { Intent: Intent.Connected, ProtectionSuspended: false };
        var servers = new List<Windows.Diagnostics.ConflictServer>();
        foreach (var profile in ActiveProfiles.Where(p => VpnProtocols.UsesRas(p.Protocol)))
        {
            if (!TryParseServer(profile, out var server))
            {
                continue;
            }

            var tunnel = Facts.Tunnels.GetValueOrDefault(profile.Id);
            // Детектору нужны все известные адреса сервера, а не только открытые нынешнему сеансу: чужое подключение
            // Windows могло пойти на любой из них.
            IReadOnlyList<uint> addresses = tunnel is null ? [] : tunnel.ServerAddresses.Concat(ServerAddressesOf(tunnel)).Distinct().ToList();
            servers.Add(new Windows.Diagnostics.ConflictServer(profile.Name, server.Host, addresses, profile.Id,
                HangUpForeign: holdsTunnels && HoldsOwnConnection(tunnel), Port: server.Port));
        }

        return servers;
    }

    /// <summary>
    /// Служба сама держит подключение: оно поднято, дозванивается или переподключается по своему расписанию.
    /// Подключение, остановленное ошибкой (неверный пароль, нет ключа IPsec), ждущее пароля или входа, отключённое
    /// пользователем в меню сети Windows или ещё не созданное, служба не поднимает: разрыв чужого подключения
    /// к тому же серверу оставил бы без связи с ним всех, в том числе другого пользователя Windows.
    /// </summary>
    private static bool HoldsOwnConnection(TunnelFacts? tunnel) =>
        tunnel is { Paused: false, ExternallyDisconnected: false, BlockingError: ErrorCategory.None, PasswordRequired: false, SignIn: null };

    /// <summary>
    /// Разрешение имён для детектора через DNS основного адаптера, как у адресов серверов. Значения берутся
    /// здесь, в очереди актора; детектор вызывает функцию в своей фоновой задаче. Без основного адаптера имена
    /// не разрешаются.
    /// </summary>
    private Func<string, IReadOnlyList<uint>>? ConflictResolver()
    {
        if (Facts.Primary is not { } primary)
        {
            return null;
        }

        var resolver = _deps.Resolver;
        var dns = ServiceDnsAddresses();
        var index = primary.InterfaceIndex;
        var logger = _deps.Logger;
        return host =>
        {
            try
            {
                using var timeout = new CancellationTokenSource(ConflictResolveTimeout);
                return resolver.ResolveAsync(host, dns, index, timeout.Token).WaitAsync(timeout.Token).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                // Имя не разрешилось: подключение сравнивается без него, как с сервером другого имени.
                logger.LogDebug(ex, "Детектор конфликтов: имя {Host} не разрешено", host);
                return [];
            }
        };
    }

    private void OnConflictsDetected(IReadOnlyList<StatusWarning>? found, int generation)
    {
        if (generation != Facts.ConflictCheckGeneration)
        {
            // Результат брошенной проверки: идёт или уже прошла более новая, её признак и выводы не трогаются.
            return;
        }

        Facts.ConflictCheckRunning = false;
        if (found is null)
        {
            return;
        }

        foreach (var warning in found.Where(w => Facts.ConflictWarnings.All(old => old.Text != w.Text)))
        {
            Journal("Предупреждение", "Конфликт: " + warning.Text);
        }

        Facts.ConflictWarnings = found;
        AppendConflictCauses();
    }
}

/// <summary>Факты о системе, которые координатор знает на текущий момент.</summary>
internal sealed class CoordinatorFacts
{
    public AdapterCandidate? Primary { get; set; }

    public string NetworkFingerprint { get; set; } = "";

    /// <summary>Публичные сети адаптеров, которые не считаются локальными; IsOverlay - адаптер виртуальной сети.</summary>
    public IReadOnlyList<(string Adapter, Ipv4Cidr Prefix, bool IsOverlay)> Conflicts { get; set; } = [];

    /// <summary>Туннели по идентификатору профиля.</summary>
    public Dictionary<Guid, TunnelFacts> Tunnels { get; } = [];

    public CompiledPolicy? Policy { get; set; }

    /// <summary>
    /// Применённые закрепления из правил для доменов: набор, по которому собраны последняя политика,
    /// её маршруты и фильтры. Меняется только в очереди актора; желаемый набор живёт в координаторе.
    /// </summary>
    public Dictionary<uint, PinnedRoute> Pinned { get; } = [];

    /// <summary>
    /// Применённые служебные закрепления узлов проверки отзыва: адрес и имена узлов, которые на него указали.
    /// Они не входят в политику (адрес не уходит напрямую целиком), а открывают только порт ссылки в защите.
    /// </summary>
    public Dictionary<uint, HashSet<string>> RevocationPins { get; } = [];

    public string? PartialError { get; set; }

    /// <summary>Команда прервана отменой клиента: ближайший тик выполняет полную сверку, хотя ошибки нет.</summary>
    public bool ReconcilePending { get; set; }

    /// <summary>
    /// Последняя сверка довела политику, фильтры WFP и маршруты до конца. Сбой позже (DNS, дозвоны) её не
    /// отменяет: по этому признаку, а не по любому PartialError, решается, применилась ли новая база адресов.
    /// </summary>
    public bool PolicyApplied { get; set; }

    /// <summary>Когда повторять сверку после неполного применения: до этого момента тик её не запускает.</summary>
    public DateTimeOffset PartialErrorRetryAt { get; set; }

    /// <summary>Пауза перед повтором сверки: растёт 2→4→…→60 с и сбрасывается успешной сверкой.</summary>
    public TimeSpan PartialErrorDelay { get; set; }

    /// <summary>Настройки не позволяют подключиться (например, не включено ни одно подключение).</summary>
    public string? ConfigError { get; set; }

    /// <summary>Пароли, запомненные до перезапуска службы: у каждого профиля свой, ввод одного не стирает другой.</summary>
    public Dictionary<Guid, char[]> MemoryPasswords { get; } = [];

    /// <summary>Профили AnyConnect, для которых пользователь начал вход: только им служба запускает помощника.</summary>
    public HashSet<Guid> SignInApproved { get; } = [];


    public Dictionary<Core.Protection.FilterGroup, (IReadOnlyList<Core.Protection.FilterSpec> Specs, int Count)> AppliedFilters { get; } = [];

    public string AppliedRoutes { get; set; } = "";

    public Windows.Dns.DnsProxyConfiguration? AppliedDnsConfiguration { get; set; }

    public Windows.Dns.DnsProxyMode DnsMode { get; set; } = Windows.Dns.DnsProxyMode.Offline;

    public bool ForceProtection { get; set; }

    public DateTimeOffset LastFullReconcile { get; set; }

    /// <summary>Начало последней сверки с полной проверкой фильтров и маршрутов (ForceProtection).</summary>
    public DateTimeOffset LastForcedReconcile { get; set; }

    public uint BfeProcessId { get; set; }

    /// <summary>Идёт пробное подключение профиля (фоновая задача): обычный дозвон не начинается.</summary>
    public bool ProfileTestRunning
    {
        get => Volatile.Read(ref _profileTestRunning);
        set => Volatile.Write(ref _profileTestRunning, value);
    }

    private bool _profileTestRunning;

    public IReadOnlyList<Core.Ipc.StatusWarning> ConflictWarnings { get; set; } = [];

    public DateTimeOffset LastConflictCheck { get; set; }

    /// <summary>Детектор конфликтов работает в фоновой задаче; второй не запускается, пока не пришёл результат.</summary>
    public bool ConflictCheckRunning { get; set; }

    /// <summary>Когда запущена идущая проверка конфликтов: зависшая дольше предела считается брошенной.</summary>
    public DateTimeOffset ConflictCheckStartedUtc { get; set; }

    /// <summary>Номер последней запущенной проверки конфликтов: поздний результат брошенной проверки отбрасывается.</summary>
    public int ConflictCheckGeneration { get; set; }

    /// <summary>Когда полная сверка последний раз пересчитала фильтры группы Direct в BFE.</summary>
    public DateTimeOffset LastDirectFilterCheck { get; set; }

    /// <summary>Российская контрольная цель не ответила напрямую при пройденной иностранной: туннель не виноват.</summary>
    public bool RussianTargetUnreachable { get; set; }

    /// <summary>Подключение закреплено за адаптером, которого нет в системе: трафик заблокирован.</summary>
    public bool PinnedAdapterMissing { get; set; }

    /// <summary>
    /// Имя закреплённого адаптера, который есть в системе, но не подключён к сети (Wi-Fi подключается после запуска
    /// Windows или переподключается); null - адаптера нет вовсе или он подключён.
    /// </summary>
    public string? PinnedAdapterOffline { get; set; }

    /// <summary>С какого момента закреплённый адаптер есть в системе, но не подключён к сети; null - его нет или он подключён.</summary>
    public DateTimeOffset? PinnedAdapterOfflineSinceUtc { get; set; }

    /// <summary>
    /// Имя закреплённого адаптера, который не подключён к сети дольше <see cref="Coordinator.PinnedOfflineGrace"/>:
    /// это уже не ожидание, а выключенный адаптер или вынутый кабель.
    /// </summary>
    public string? PinnedAdapterDisconnected { get; set; }

    /// <summary>О каком состоянии закреплённого адаптера уже написана ошибка в журнале.</summary>
    public PinnedMissingReport PinnedMissingReported { get; set; }
}

/// <summary>Причина, по которой закреплённый основной адаптер не выбран.</summary>
internal enum PinnedMissingReport
{
    None,

    /// <summary>Адаптера нет в системе.</summary>
    Gone,

    /// <summary>Адаптер есть, но давно не подключён к сети.</summary>
    Disconnected,
}
