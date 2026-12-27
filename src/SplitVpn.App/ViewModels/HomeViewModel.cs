using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SplitVpn.App.Services;
using SplitVpn.App.Views;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Policy;
using SplitVpn.Core.State;
using SplitVpn.Core.Settings;
using Wpf.Ui.Controls;

namespace SplitVpn.App.ViewModels;

/// <summary>Главная: одна большая кнопка, фактическое состояние словами, сеанс, предупреждения с действием.</summary>
public sealed partial class HomeViewModel : PageViewModel
{
    /// <summary>Предупреждение службы о постоянном ограничении: показывается строкой, а не жёлтой карточкой.</summary>
    private const string Ipv6WarningCode = "ipv6-restricted";

    private const string DohNote = "При DNS-over-HTTPS в браузере правила для доменов могут не сработать: браузер разрешает имена сам. Путь трафика определяют правила для IP-адресов.";

    private const string Ipv6Note = "IPv6 ограничен: публичный IPv6 блокируется, пока включена защита.";

    /// <summary>Байты туннелей на прошлом опросе: по ним считается скорость каждого туннеля.</summary>
    private readonly System.Diagnostics.Stopwatch _elapsed = System.Diagnostics.Stopwatch.StartNew();
    private readonly Dictionary<Guid, (TimeSpan Time, ulong Sent, ulong Received)> _tunnelBytes = [];

    /// <summary>
    /// Выключение подключения совсем — правка всех настроек: такие правки идут по одной. Очередь — цепочка
    /// задач в потоке интерфейса: каждое выключение ждёт завершения предыдущего.
    /// </summary>
    private Task _turnOffTail = Task.CompletedTask;

    /// <summary>Доска маршрутизации из настроек: по ней видно, назначено ли туннелю хоть что-нибудь. null — не прочитана.</summary>
    private HashSet<Guid>? _routedProfiles;

    public HomeViewModel(MainViewModel main)
        : base(main, "Главная", SymbolRegular.Home24)
    {
        // Пока идёт «Подключить» или «Отключить», главная кнопка говорит, что происходит.
        main.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.BusyAction))
            {
                UpdateButtonText();
            }
            else if (e.PropertyName == nameof(MainViewModel.IsBusy))
            {
                SignInCommand.NotifyCanExecuteChanged();
                ConnectWithPasswordCommand.NotifyCanExecuteChanged();
                ToggleTunnelCommand.NotifyCanExecuteChanged();
                PrimaryActionCommand.NotifyCanExecuteChanged();
            }
            else if (e.PropertyName is nameof(MainViewModel.ServiceAvailable) or nameof(MainViewModel.CommandWaitingForDial)
                or nameof(MainViewModel.CanSendCommands) or nameof(MainViewModel.CanDisconnect))
            {
                // Пока идущая команда ждёт конца дозвона, главная кнопка «Отключить» доступна. Служба останавливается
                // («Остановить службу») или программа экстренно выключена — кнопка недоступна сразу, а не к следующему опросу.
                PrimaryActionCommand.NotifyCanExecuteChanged();
            }
        };
    }

    /// <summary>
    /// Подключения из настроек службы: всего и включённых. null — список от службы не получен (служба ещё не
    /// ответила, недоступна или отказала). Без включённых подключений «Подключить» ведёт в тупик, поэтому главная
    /// кнопка тогда ведёт на страницу «Подключения» — но только по полученному списку: пока его нет, пустой список
    /// значит «не загружен», а не «подключений нет».
    /// </summary>
    private (int Total, int Enabled)? _profileCounts;

    /// <summary>Идёт чтение списка подключений по опросу: следующий опрос не отправляет второй запрос.</summary>
    private bool _profileCountsLoading;

    /// <summary>Подключение из состояния службы на прошлом опросе: его смена — повод перечитать список подключений.</summary>
    private string? _lastProfileName;

    /// <summary>Что делает главная кнопка, пока подключать нечего.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SetupHint))]
    private HomeSetupAction _setupAction;

    /// <summary>
    /// Пояснение под главной кнопкой, когда подключать нечего; null — пояснения нет. Выводится из
    /// <see cref="SetupAction"/>: подсказка и надпись кнопки не могут разойтись.
    /// </summary>
    public string? SetupHint => SetupAction switch
    {
        HomeSetupAction.AddConnection => "Подключений пока нет: добавьте данные VPN-сервера, которые выдал провайдер VPN или администратор.",
        HomeSetupAction.OpenConnections => "Все подключения выключены. Включите нужное на странице «Подключения»: роль «Опорное» или «Дополнительное».",
        _ => null,
    };

    public ObservableCollection<WarningRow> Warnings { get; } = [];

    /// <summary>Что сделать по ошибке, по шагам и по порядку.</summary>
    public ObservableCollection<string> ErrorSteps { get; } = [];

    /// <summary>Состояние каждого поднимаемого туннеля: опорный первым.</summary>
    public ObservableCollection<TunnelRow> Tunnels { get; } = [];

    [ObservableProperty]
    private string _buttonText = "Подключить";

    /// <summary>Последствия нажатия главной кнопки, когда надписи для них мало; null - подсказки нет.</summary>
    [ObservableProperty]
    private string? _buttonHint;

    [ObservableProperty]
    private bool _isConnectedIntent;

    [ObservableProperty]
    private string _profile = "—";

    [ObservableProperty]
    private string _adapter = "—";

    [ObservableProperty]
    private string _vpnAddress = "—";

    [ObservableProperty]
    private string _duration = "—";

    [ObservableProperty]
    private string _sent = "—";

    [ObservableProperty]
    private string _received = "—";

    [ObservableProperty]
    private string? _errorText;

    /// <summary>Постоянные пояснения (IPv6, DNS-over-HTTPS) — одной серой строкой внизу страницы.</summary>
    [ObservableProperty]
    private string _note = DohNote;

    /// <summary>Состояние «Ошибка»: повторы остановлены до действия пользователя — показывается «Повторить».</summary>
    [ObservableProperty]
    private bool _canRetry;

    /// <summary>Сбойное состояние, у которого есть следующий шаг: «Проверить данные входа», «Открыть «Диагностику»».</summary>
    [ObservableProperty]
    private bool _hasErrorAction;

    /// <summary>Что делать по причине сбоя: «Проверить подключение», «Открыть диагностику».</summary>
    [ObservableProperty]
    private string _errorActionText = "";

    /// <summary>Есть подробная расшифровка ошибки: показывается отдельной карточкой под состоянием.</summary>
    [ObservableProperty]
    private bool _hasErrorDetails;

    /// <summary>Что произошло — одной фразой, без кода.</summary>
    [ObservableProperty]
    private string _errorSummary = "";

    /// <summary>Почему так вышло: механика отказа.</summary>
    [ObservableProperty]
    private string _errorMeaning = "";

    /// <summary>Код ошибки словами; null — кода нет (например, таймаут).</summary>
    [ObservableProperty]
    private string? _errorCodeText;

    /// <summary>Сертификат сервера, если его удалось посмотреть.</summary>
    [ObservableProperty]
    private string? _errorCertificateText;

    /// <summary>Защиту можно снять: она включена или система в сбойном состоянии.</summary>
    [ObservableProperty]
    private bool _canRestore;

    [ObservableProperty]
    private StateTone _tone = StateTone.Neutral;

    [ObservableProperty]
    private SymbolRegular _stateSymbol = SymbolRegular.PlugDisconnected24;

    /// <summary>Идёт подключение или переподключение: вместо значка — кольцо ожидания.</summary>
    [ObservableProperty]
    private bool _isTransitioning;

    [ObservableProperty]
    private bool _passwordRequired;

    /// <summary>Счётчик запросов фокуса на поле пароля: представление реагирует на каждое изменение.</summary>
    [ObservableProperty]
    private int _passwordFocusToken;

    /// <summary>Подключение, которому нужен пароль: пароль уходит именно ему, а не опорному.</summary>
    [ObservableProperty]
    private string _passwordTitle = "Требуется пароль";

    private Guid? _passwordProfileId;

    [ObservableProperty]
    private string _password = "";

    /// <summary>Туннель AnyConnect ждёт входа: карточка с кнопкой «Войти».</summary>
    [ObservableProperty]
    private bool _signInRequired;

    [ObservableProperty]
    private string _signInTitle = "Требуется вход";

    [ObservableProperty]
    private string? _signInError;

    private Guid? _signInProfileId;

    /// <summary>
    /// Доска маршрутизации читается один раз при открытии страницы: по ней видно, что туннель поднят, но ничего
    /// не несёт. Опрос состояния настройки не запрашивает. Без ответа службы подсказки просто нет.
    /// </summary>
    public override async Task OnOpenedAsync()
    {
        try
        {
            var settings = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            SetProfileCounts(settings);
            var targets = settings.AllTargets.Select(t => t.Target).ToHashSet();
            _routedProfiles = settings.Profiles.Where(p => targets.Contains(RouteTarget.Tunnel(p.Id))).Select(p => p.Id).ToHashSet();
            foreach (var group in settings.Groups.Where(g => targets.Contains(RouteTarget.Group(g.Id))))
            {
                _routedProfiles.UnionWith(group.Members);
            }
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            _routedProfiles = null;
            return;
        }

        if (Main.Status is { } status)
        {
            var states = status.Tunnels.ToDictionary(t => t.ProfileId);
            foreach (var row in Tunnels)
            {
                if (states.TryGetValue(row.ProfileId, out var tunnel)) { row.Note = NothingRouted(tunnel) && !tunnel.Paused ? "на это подключение ничего не направлено" : null; }
            }
        }
    }

    public override void OnStatus(StatusDto? status)
    {
        if (status is null)
        {
            IsConnectedIntent = false;
            // Служба недоступна: прочитанный раньше список подключений больше не считается полученным — после
            // возвращения службы он читается заново, а до того главная кнопка обычная, без подсказки.
            _profileCounts = null;
            _lastProfileName = null;
            UpdateSetupAction(null);
            UpdateButtonText();
            Warnings.Clear();
            Note = DohNote;
            Tone = StateTone.Critical;
            StateSymbol = SymbolRegular.ErrorCircle24;
            IsTransitioning = false;
            ErrorText = null;
            SyncErrorDetails(null);
            CanRetry = false;
            HasErrorAction = false;
            CanRestore = false;
            // Служба занята и не ответила вовремя - она жива, и набираемый пароль ей ещё нужен: карточка
            // с полем остаётся, как остаются открытыми окна входа. Служба остановлена - запрос пароля устарел.
            if (Main.UnavailableReason != ServiceUnavailableReason.Timeout)
            {
                PasswordRequired = false;
                // Скрываем форму до нового статуса. Черновик привязан к прежнему ID и очистится при смене туннеля.

            }

            SignInRequired = false;
            _signInProfileId = null;
            Tunnels.Clear();
            _tunnelBytes.Clear();
            Profile = Adapter = VpnAddress = Duration = Sent = Received = "—";
            ApplyEmergency();
            return;
        }

        IsConnectedIntent = MainViewModel.IsConnectedIntent(status);
        if (_profileCounts is null ? !_profileCountsLoading : status.ProfileName != _lastProfileName)
        {
            // Список ещё не получен (служба поднялась после открытия главной) или сменилось опорное подключение
            // (включили, выключили, добавили): список подключений читается заново.
            _ = RefreshProfileCountsAsync();
        }

        _lastProfileName = status.ProfileName;
        UpdateSetupAction(status);
        UpdateButtonText();
        Profile = status.ProfileName ?? "не выбрано";
        if (status.Protocol is { } protocol) { Profile += " · " + VpnProtocols.Name(protocol); }
        Adapter = status.PrimaryAdapterName ?? "недоступен";
        // Адрес и длительность — туннеля из плитки «Подключение»; при нескольких туннелях это видно по подписи.
        var owner = status.Tunnels.Count > 1 && status.ProfileName is { } name ? $" · «{name}»" : "";
        VpnAddress = status.VpnAddress is { } address ? address + owner : "—";
        Duration = status.SessionStartedUtc is { } started ? Format.Duration(DateTimeOffset.UtcNow - started) + owner : "—";
        Sent = status.State == ConnectionState.Connected ? Format.Bytes(status.BytesSent) : "—";
        Received = status.State == ConnectionState.Connected ? Format.Bytes(status.BytesReceived) : "—";
        // У «Трафик заблокирован» своего текста ошибки нет, а причин две: подключение выключено его выключателем или
        // нет основного адаптера.
        var pausedByUser = UiText.BlockedByPause(status);
        ErrorText = status.ErrorText ?? (status.State == ConnectionState.TrafficBlocked
            ? pausedByUser is null
                ? "Основной адаптер недоступен — проверьте Wi-Fi или кабель."
                : pausedByUser + " Включить обратно можно кнопкой в строке подключения ниже."
            : null);
        SyncErrorDetails(ErrorText is null ? null : status.ErrorHelp);
        CanRetry = status.State == ConnectionState.Error && IsConnectedIntent;
        // Выключенное пользователем подключение диагностировать незачем: включает его кнопка в строке на этой же странице.
        HasErrorAction = status.State is ConnectionState.Error or ConnectionState.TrafficBlocked or ConnectionState.PartiallyApplied && pausedByUser is null;
        ErrorActionText = ErrorActionFor(status).Text;
        CanRestore = MainViewModel.CanRestore(status);
        SyncPassword(status);
        SyncSignIn(status);
        (Tone, StateSymbol, IsTransitioning) = status.State switch
        {
            ConnectionState.Connected => (StateTone.Success, SymbolRegular.ShieldCheckmark24, false),
            ConnectionState.Error or ConnectionState.PartiallyApplied or ConnectionState.TrafficBlocked => (StateTone.Critical, SymbolRegular.ShieldError24, false),
            ConnectionState.Reconnecting or ConnectionState.Connecting or ConnectionState.ApplyingRoutes or ConnectionState.PreparingProtection => (StateTone.Accent, SymbolRegular.ArrowSync24, true),
            ConnectionState.PasswordRequired => (StateTone.Caution, SymbolRegular.Password24, false),
            ConnectionState.DisconnectedExternally => (StateTone.Caution, SymbolRegular.PlugDisconnected24, false),
            _ when status.ProtectionSuspended => (StateTone.Caution, SymbolRegular.ShieldDismiss24, false),
            _ when status.ProtectionActive => (StateTone.Caution, SymbolRegular.ShieldLock24, false),
            _ => (StateTone.Neutral, SymbolRegular.PlugDisconnected24, false),
        };
        SyncTunnels(status);
        SyncWarnings(status.Warnings);
        ApplyEmergency();
    }

    /// <summary>
    /// Программа экстренно выключена: спокойное «внимание», а не ошибка — Windows работает без программы, как и просили.
    /// Подключать, повторять и снимать защиту нечего; вместо главной кнопки — «Включить программу».
    /// </summary>
    internal void ApplyEmergency()
    {
        if (!Main.Emergency.IsOff)
        {
            return;
        }

        (Tone, StateSymbol, IsTransitioning) = (StateTone.Caution, SymbolRegular.Power24, false);
        ErrorText = null;
        SyncErrorDetails(null);
        CanRetry = false;
        HasErrorAction = false;
        CanRestore = false;
    }

    /// <summary>Надпись кнопки: во время команды — что идёт, иначе — что произойдёт по нажатию.</summary>
    private void UpdateButtonText()
    {
        ButtonText = Main.BusyAction ?? (IsConnectedIntent ? UiText.DisconnectKeepingProtection : SetupAction switch
        {
            HomeSetupAction.AddConnection => "Добавить подключение",
            HomeSetupAction.OpenConnections => "Открыть «Подключения»",
            _ => "Подключить",
        });
        ButtonHint = Main.BusyAction is null && IsConnectedIntent
            ? "VPN отключится, а защита останется: часть интернета, которая шла через VPN, будет заблокирована. "
                + "Чтобы вернуть обычный интернет, нажмите «Отключить и восстановить интернет»."
            : null;
    }

    /// <summary>
    /// Подключать нечего: подключений нет или все выключены, а VPN не запрошен. Пока служба недоступна, список
    /// подключений от неё не получен или служба поднимает туннели, кнопка обычная.
    /// </summary>
    private void UpdateSetupAction(StatusDto? status)
    {
        SetupAction = status is null || IsConnectedIntent || status.Tunnels.Count > 0 || _profileCounts is not { } counts
            ? HomeSetupAction.None
            : counts.Total == 0 ? HomeSetupAction.AddConnection
            : counts.Enabled == 0 ? HomeSetupAction.OpenConnections
            : HomeSetupAction.None;
        PrimaryActionCommand.NotifyCanExecuteChanged();
    }

    /// <summary>Список подключений получен от службы: главная кнопка и подсказка под ней меняются вместе.</summary>
    internal void SetProfileCounts(AppSettings settings)
    {
        _profileCounts = (settings.Profiles.Count, settings.Profiles.Count(p => p.Role != ProfileRole.Off));
        UpdateSetupAction(Main.Status);
        UpdateButtonText();
    }

    private async Task RefreshProfileCountsAsync()
    {
        _profileCountsLoading = true;
        try
        {
            SetProfileCounts(await Service.RequestAsync<AppSettings>(new GetSettingsRequest()));
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            // Список не получен: кнопка остаётся обычной, следующий опрос или открытие главной прочитают его снова.
        }
        finally
        {
            _profileCountsLoading = false;
        }
    }

    private bool CanPrimaryAction => SetupAction != HomeSetupAction.None ? !Main.IsBusy : Main.ToggleConnectionCommand.CanExecute(null);

    /// <summary>Главная кнопка: подключить или отключить, а если подключать нечего — перейти к подключениям.</summary>
    [RelayCommand(CanExecute = nameof(CanPrimaryAction))]
    private async Task PrimaryActionAsync()
    {
        switch (SetupAction)
        {
            case HomeSetupAction.AddConnection:
                Main.NavigateTo(Main.Connections);
                // Повторное нажатие не плодит пустые черновики: открывается уже начатый. Черновик создаётся после
                // загрузки списка: первое подключение сразу опорное.
                await Main.Connections.AddOrOpenDraftAsync();
                break;
            case HomeSetupAction.OpenConnections:
                Main.NavigateTo(Main.Connections);
                break;
            default:
                // ExecuteAsync доступность не проверяет: нажатие, пришедшее до обновления кнопки, не уходит службе,
                // которая останавливается.
                if (Main.ToggleConnectionCommand.CanExecute(null))
                {
                    await Main.ToggleConnectionCommand.ExecuteAsync(null);
                }

                break;
        }
    }

    private void SyncTunnels(StatusDto status)
    {
        var rows = status.Tunnels.Select(t => TunnelRow.From(t, Speed(t), NothingRouted(t))).ToList();
        foreach (var gone in _tunnelBytes.Keys.Where(id => status.Tunnels.All(t => t.ProfileId != id)).ToList())
        {
            _tunnelBytes.Remove(gone);
        }

        // Тот же состав в том же порядке — строки обновляются на месте: фокус и открытое меню строки не теряются.
        if (rows.Select(r => r.ProfileId).SequenceEqual(Tunnels.Select(r => r.ProfileId)))
        {
            for (var i = 0; i < rows.Count; i++)
            {
                Tunnels[i].CopyFrom(rows[i]);
            }

            return;
        }

        Tunnels.Clear();
        foreach (var row in rows)
        {
            Tunnels.Add(row);
        }
    }

    /// <summary>Скорость по байтам самого туннеля: разница с прошлым опросом. null — считать пока не по чему.</summary>
    private string? Speed(TunnelStatusDto tunnel)
    {
        var now = _elapsed.Elapsed;
        string? text = null;
        if (_tunnelBytes.TryGetValue(tunnel.ProfileId, out var last) && tunnel.State == ConnectionState.Connected
            && tunnel.BytesSent >= last.Sent && tunnel.BytesReceived >= last.Received)
        {
            var seconds = Math.Max(TimeSpan.FromTicks(1).TotalSeconds, (now - last.Time).TotalSeconds);
            text = $"↑ {Format.Bytes((tunnel.BytesSent - last.Sent) / seconds)}/с ↓ {Format.Bytes((tunnel.BytesReceived - last.Received) / seconds)}/с";
        }

        _tunnelBytes[tunnel.ProfileId] = (now, tunnel.BytesSent, tunnel.BytesReceived);
        return text;
    }

    /// <summary>
    /// Туннель поднят, а на доске ему ничего не назначено: ни правил, ни «остального интернета», ни группы,
    /// ни сетей шлюза. Такое подключение работает вхолостую, и это стоит показать.
    /// </summary>
    private bool NothingRouted(TunnelStatusDto tunnel) => tunnel.State == ConnectionState.Connected && _routedProfiles is { } routed && !routed.Contains(tunnel.ProfileId);

    /// <summary>
    /// Карточка пароля видна, пока пароль нужен хотя бы одному туннелю — даже если общее состояние другое
    /// (например, «Ошибка» соседнего туннеля): иначе опрос закрывал бы карточку посреди набора.
    /// </summary>
    private void SyncPassword(StatusDto status)
    {
        // Туннелю AnyConnect нужен вход на шлюзе, а не пароль: для него своя карточка.
        var tunnel = status.Tunnels.FirstOrDefault(t => t is { State: ConnectionState.PasswordRequired, SignIn: null });
        PasswordRequired = tunnel is not null || (status.State == ConnectionState.PasswordRequired && status.Tunnels.All(t => t.SignIn is null));
        if (tunnel?.ProfileId != _passwordProfileId || !PasswordRequired)
        {
            // Набранный пароль относится к прежнему туннелю: другому подключению он не уходит.
            Password = "";
        }

        _passwordProfileId = tunnel?.ProfileId;
        PasswordTitle = tunnel is null ? "Требуется пароль" : $"Требуется пароль для «{tunnel.Name}»";
    }

    /// <summary>
    /// Вход в AnyConnect: окно ждёт, пока шлюз попросит данные, — кнопка есть только у туннеля, который ждёт
    /// действия пользователя; открытое окно входа служба закроет сама.
    /// </summary>
    private void SyncSignIn(StatusDto status)
    {
        var tunnel = status.Tunnels.FirstOrDefault(t => t.SignIn is not null);
        _signInProfileId = tunnel?.ProfileId;
        SignInRequired = tunnel is not null;
        SignInTitle = tunnel is null ? "Требуется вход" : $"Требуется вход в «{tunnel.Name}»";
        SignInError = tunnel?.SignIn?.Error;
    }

    /// <summary>Команда службе не начнётся, пока идёт другая: кнопки недоступны, а не молча ничего не делают.</summary>
    private bool CanRunCommand => !Main.IsBusy;

    [RelayCommand(CanExecute = nameof(CanRunCommand))]
    private Task SignInAsync() => _signInProfileId is { } id ? Main.ActivateSignIn?.Invoke(id) == true ? Task.CompletedTask : Main.RunCommandAsync(new BeginSignInRequest(id)) : Task.CompletedTask;

    [RelayCommand(CanExecute = nameof(CanRunCommand))]
    private async Task ConnectWithPasswordAsync()
    {
        if (string.IsNullOrEmpty(Password) || Main.IsBusy)
        {
            return;
        }

        var password = Password;
        if (await Main.RunCommandAsync(new ConnectRequest(_passwordProfileId, password)) && Password == password)
        {
            Password = "";
        }
    }

    [RelayCommand]
    private void OpenRouting() => Main.NavigateTo(Main.Routing);

    /// <summary>
    /// Куда вести пользователя по сбойному состоянию: данные входа, сертификат и адрес — в «Подключения»,
    /// остальное (в том числе заблокированный трафик и неполное применение) — в «Диагностику».
    /// </summary>
    private static (string Text, bool ToConnections) ErrorActionFor(StatusDto? status) => status?.State switch
    {
        ConnectionState.TrafficBlocked or ConnectionState.PartiallyApplied => ("Открыть «Диагностику»", false),
        _ => (status?.ErrorCategory ?? ErrorCategory.Other) switch
        {
            ErrorCategory.Authentication => ("Проверить данные входа", true),
            ErrorCategory.Certificate => ("Проверить сертификаты", true),
            ErrorCategory.NameResolution or ErrorCategory.ServerUnreachable => ("Проверить адрес сервера", true),
            _ => ("Открыть «Диагностику»", false),
        },
    };

    [RelayCommand]
    private void ErrorAction() => Main.NavigateTo(ErrorActionFor(Main.Status).ToConnections ? Main.Connections : Main.Diagnostics);

    /// <summary>
    /// Подробности отказа: что значит код и что делать. Шаги нумеруются здесь — в таком виде их читает
    /// и экранный диктор, и буфер обмена.
    /// </summary>
    private void SyncErrorDetails(ConnectionErrorHelp? help)
    {
        HasErrorDetails = help is not null;
        ErrorSummary = help?.Summary ?? "";
        ErrorMeaning = help?.Meaning ?? "";
        ErrorCodeText = help?.CodeText;
        ErrorCertificateText = help?.CertificateText;
        var steps = help is null
            ? []
            : help.Steps.Select((step, index) => string.Create(CultureInfo.InvariantCulture, $"{index + 1}. {step}")).ToList();
        if (steps.SequenceEqual(ErrorSteps))
        {
            return;
        }

        ErrorSteps.Clear();
        foreach (var step in steps)
        {
            ErrorSteps.Add(step);
        }
    }

    /// <summary>Сведения об ошибке одним куском: их удобно приложить к обращению за помощью.</summary>
    [RelayCommand]
    private void CopyError()
    {
        var lines = new List<string> { ErrorSummary, ErrorText ?? "", ErrorMeaning, ErrorCertificateText ?? "", ErrorCodeText ?? "" };
        lines.AddRange(ErrorSteps);
        try
        {
            Clipboard.SetText(string.Join(Environment.NewLine, lines.Where(line => line.Length > 0)));
            ShowMessage("Сведения об ошибке скопированы в буфер обмена.", isError: false);
        }
        catch (ExternalException ex)
        {
            // Буфером обмена владеет другая программа: копирование просто не состоялось.
            SplitVpn.Core.Diagnostics.Verbose.Write("Ui", "буфер обмена недоступен: " + ex.Message);
            ShowError(ClipboardBusy);
        }
    }

    /// <summary>
    /// Включает или отключает один туннель прямо сейчас, не трогая настройки. Про опорное подключение
    /// спрашиваем: его отключение включает защиту при обрыве и оставляет без интернета вообще.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanRunCommand))]
    private async Task ToggleTunnelAsync(TunnelRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        if (!row.Paused && row.IsAnchor && !await ConfirmAnchorOffAsync(row.Name))
        {
            return;
        }

        await Main.RunCommandAsync(new SetTunnelPausedRequest(row.ProfileId, !row.Paused));
    }

    /// <summary>Ручное отключение - не обрыв: режим «Разрешить всё» его трафик напрямую не выпускает.</summary>
    internal Task<bool> ConfirmAnchorOffAsync(string name) => Main.Confirm(
        $"Отключить «{name}»?",
        $"Через «{name}» идёт остальной интернет. Пока оно отключено, защита блокирует трафик, который шёл через него "
            + "(и в режиме «Разрешить всё»). Если других подключений для остального интернета нет, интернета не будет, "
            + "пока вы не включите подключение обратно.",
        "Отключить");

    /// <summary>
    /// Выключить подключение совсем: это уже правка настроек, она переживает перезапуск. Цели, назначенные
    /// на него, служба иначе не пропустит — поэтому сначала переводим их на прямой выход и говорим об этом.
    /// </summary>
    [RelayCommand]
    private Task TurnOffTunnelAsync(TunnelRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return TurnOffProfileAsync(row.ProfileId);
    }

    /// <summary>То же для любого подключения по его идентификатору: этим путём выключает и меню в трее.</summary>
    public Task TurnOffProfileAsync(Guid profileId) => RunAsync(async () =>
    {
        // Выключения из трея и с главной идут по одному: два одновременных прочитали бы одни и те же
        // настройки, и второе сохранение вернуло бы роль подключению, выключенному первым.
        var previous = _turnOffTail;
        var done = new TaskCompletionSource();
        _turnOffTail = done.Task;
        await previous;
        try
        {
            var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (fresh.Profile(profileId) is not { Role: not ProfileRole.Off } profile)
            {
                return null;
            }

            var direct = ConnectionEdits.NewlyDirect(fresh, ConnectionEdits.SaveProfile(fresh, profile with { Role = ProfileRole.Off }));
            var consequence = direct.Count > 0
                ? $" Напрямую, мимо VPN, пойдут: {string.Join(", ", direct)}."
                : "";
            if (!await Main.Confirm("Выключить подключение совсем?",
                $"«{profile.Name}» не будет подниматься, пока вы не включите его на странице «Подключения»." + consequence,
                "Выключить"))
            {
                return null;
            }

            // Пока окно подтверждения было открыто, настройки могли измениться: сохраняем поверх свежих.
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (fresh.Profile(profileId) is not { Role: not ProfileRole.Off } current)
            {
                return null;
            }

            var updated = ConnectionEdits.SaveProfile(fresh, current with { Role = ProfileRole.Off });
            if (ConnectionEdits.NewlyDirect(fresh, updated).Except(direct).Any())
            {
                ShowMessage("Настройки изменились, пока было открыто подтверждение: выключите подключение ещё раз.", isError: true);
                return null;
            }

            await Service.CommandAsync(new SaveSettingsRequest(updated, SettingsSerializer.Revision(fresh)));
            return $"«{profile.Name}» выключено.";
        }
        finally
        {
            done.SetResult();
        }
    });

    /// <summary>Действие предупреждения: переход на нужную страницу, окно Windows или команда службе.</summary>
    [RelayCommand]
    private async Task WarningActionAsync(WarningRow warning)
    {
        ArgumentNullException.ThrowIfNull(warning);
        switch (warning.ActionCode ?? warning.Code)
        {
            case "geo-update":
                Main.NavigateTo(Main.Routing);
                await Main.Routing.UpdateGeoCommand.ExecuteAsync(null);
                break;
            case "geo-review":
            case "group-degraded":
                Main.NavigateTo(Main.Routing);
                break;
            case "update-install":
                Main.NavigateTo(Main.About);
                await Main.About.InstallUpdateCommand.ExecuteAsync(null);
                break;
            case "update-open":
                Main.NavigateTo(Main.About);
                break;
            case "enter-password":
                PasswordRequired = true;
                // Карточка могла быть уже видна: действие всё равно переводит фокус в поле пароля.
                PasswordFocusToken++;
                break;
            case "sign-in":
                await SignInAsync();
                break;
            case "foreign-vpn":
            case "foreign-routes":
                OpenNetworkConnections();
                break;
            case "public-onlink":
                Main.NavigateTo(Main.Protection);
                break;
            default:
                Main.NavigateTo(Main.Diagnostics);
                break;
        }
    }

    /// <summary>«Сетевые подключения» Windows: там видно и отключается чужое VPN-подключение.</summary>
    private void OpenNetworkConnections()
    {
        try
        {
            Process.Start(new ProcessStartInfo("control.exe", "ncpa.cpl") { UseShellExecute = true });
        }
        catch (Win32Exception ex)
        {
            SplitVpn.Core.Diagnostics.Verbose.Write("Ui", "«Сетевые подключения» не открылись: " + ex.Message);
            ShowError("Не удалось открыть «Сетевые подключения». Откройте их вручную: Win+R, затем ncpa.cpl.");
        }
    }

    /// <summary>Буфер обмена занят другой программой (менеджер буфера, удалённый рабочий стол).</summary>
    internal const string ClipboardBusy = "Не удалось скопировать: буфер обмена занят другой программой. Повторите через несколько секунд.";

    private void SyncWarnings(IReadOnlyList<StatusWarning> warnings)
    {
        // Постоянное ограничение IPv6 — не повод для жёлтой карточки на каждом опросе: оно уходит в серую строку
        // вместе с пояснением про DNS-over-HTTPS, чтобы одно и то же не висело на нескольких страницах.
        Note = warnings.Any(w => w.Code == Ipv6WarningCode) ? Ipv6Note + " " + DohNote : DohNote;
        var rows = warnings.Where(w => w.Code != Ipv6WarningCode).Select(WarningRow.From).ToList();
        if (rows.SequenceEqual(Warnings))
        {
            return;
        }

        Warnings.Clear();
        foreach (var row in rows)
        {
            Warnings.Add(row);
        }
    }
}

/// <summary>Что делает главная кнопка, когда подключать нечего.</summary>
public enum HomeSetupAction
{
    /// <summary>Обычная кнопка «Подключить» / «Отключить».</summary>
    None,

    /// <summary>Подключений нет: кнопка открывает «Подключения» с новым черновиком.</summary>
    AddConnection,

    /// <summary>Подключения есть, но все выключены: кнопка открывает «Подключения».</summary>
    OpenConnections,
}

/// <summary>
/// Предупреждение с кнопкой следующего шага. Часть кодов служба присылает без действия — куда с ними идти,
/// знает интерфейс: чужое VPN-подключение отключают в «Сетевых подключениях», группу правят в «Маршрутизации».
/// </summary>
public sealed record WarningRow(string Code, string Text, string? ActionCode, string? ActionText)
{
    /// <summary>Имя строки для экранного диктора.</summary>
    public override string ToString() => ActionText is null ? Text : $"{Text} Действие: {ActionText}.";

    public static WarningRow From(StatusWarning warning)
    {
        ArgumentNullException.ThrowIfNull(warning);
        return new WarningRow(warning.Code, warning.Text, warning.ActionCode, ActionTextFor(warning));
    }

    private static string? ActionTextFor(StatusWarning warning) => warning.ActionCode switch
    {
        "geo-update" => "Загрузить базу",
        "geo-review" => "Рассмотреть",
        "update-install" => "Обновить",
        "update-open" => "Посмотреть",
        "enter-password" => "Ввести пароль",
        "sign-in" => "Войти",
        not null => "Подробнее",
        null => warning.Code switch
        {
            "foreign-vpn" or "foreign-routes" => "Сетевые подключения",
            "public-onlink" => "Защита и DNS",
            "group-degraded" => "Маршрутизация",
            "wfp-hard-permit" => "Диагностика",
            _ => null,
        },
    };
}

/// <summary>
/// Строка о туннеле на главной: чем он поднят, что несёт и с какой скоростью. Опрос обновляет строку на месте
/// (длительность и скорость меняются каждый раз): пересоздание сбрасывало бы фокус и закрывало меню «Ещё действия».
/// </summary>
public sealed partial class TunnelRow(Guid profileId) : ObservableObject
{
    internal string? Rate { get; private set; }

    public Guid ProfileId { get; } = profileId;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ToggleName))]
    private string _name = "";

    [ObservableProperty]
    private ProfileRole _role;

    [ObservableProperty]
    private string _roleText = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusLine))]
    private string _protocol = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusLine))]
    private string _state = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusLine))]
    private string _detail = "";

    /// <summary>Строка состояния целиком: на главной она сокращается многоточием, полный текст — в подсказке.</summary>
    public string StatusLine => $"{State} · {Protocol} · {Detail}";

    [ObservableProperty]
    private string? _note;

    [ObservableProperty]
    private StateTone _tone;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Enabled), nameof(ToggleName), nameof(ToggleSymbol))]
    private bool _paused;

    [ObservableProperty]
    private bool _isAnchor;

    /// <summary>Переключатель включён, когда туннель не положен вручную.</summary>
    public bool Enabled => !Paused;

    /// <summary>Имя переключателя для экранного диктора: у каждой строки своё.</summary>
    public string ToggleName => (Paused ? "Включить " : "Отключить ") + Name;

    /// <summary>Значок показывает, что произойдёт по нажатию. Оба имени уже используются в проекте.</summary>
    public SymbolRegular ToggleSymbol => Paused ? SymbolRegular.PlugDisconnected24 : SymbolRegular.PlugConnected24;

    /// <summary>Имя строки для экранного диктора.</summary>
    public override string ToString() =>
        $"{Name}, {RoleText}, {Protocol}: {State}, {Detail}" + (Note is null ? "" : ". " + Note);

    /// <summary>Переносит значения свежей строки того же туннеля: уведомления идут только об изменившихся свойствах.</summary>
    public void CopyFrom(TunnelRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        Name = row.Name;
        Role = row.Role;
        RoleText = row.RoleText;
        Protocol = row.Protocol;
        State = row.State;
        Detail = row.Detail;
        Rate = row.Rate;
        Note = row.Note;
        Tone = row.Tone;
        Paused = row.Paused;
        IsAnchor = row.IsAnchor;
    }

    public static TunnelRow From(TunnelStatusDto tunnel, string? speed, bool nothingRouted)
    {
        ArgumentNullException.ThrowIfNull(tunnel);
        var tone = tunnel.State switch
        {
            ConnectionState.Connected => StateTone.Success,
            ConnectionState.Error or ConnectionState.TrafficBlocked or ConnectionState.PartiallyApplied => StateTone.Critical,
            ConnectionState.Disconnected or ConnectionState.DisconnectedExternally => StateTone.Neutral,
            _ => StateTone.Caution,
        };

        var parts = new List<string>();
        if (tunnel.Paused)
        {
            // Положено пользователем — это не ошибка и не сбой: говорим, как вернуть.
            parts.Add("отключено вами; «Подключить» поднимет снова");
        }
        else if (tunnel.ErrorText is { } error)
        {
            parts.Add(error);
        }
        else if (tunnel.SignIn is { Kind: SignInKind.Required })
        {
            parts.Add("нужен вход");
        }
        else
        {
            parts.Add(tunnel.VpnAddress is { } address ? "адрес " + address : "адрес не получен");
        }

        if (tunnel.State == ConnectionState.Connected && tunnel.SessionStartedUtc is { } started)
        {
            parts.Add(Format.Duration(DateTimeOffset.UtcNow - started));
        }

        if (tunnel.State == ConnectionState.Connected && tunnel.Quality is { } quality)
        {
            parts.Add(Format.Quality(quality));
        }

        if (tunnel.ServerNetworks is { } gateway)
        {
            // Названия протоколов шифрования неспециалисту ничего не говорят: важно, быстрый канал или запасной.
            parts.Add(gateway.DtlsActive ? "быстрый канал (UDP)" : "обычный канал (TCP)");
            parts.Add(Format.Count(gateway.TotalNetworks, "сеть", "сети", "сетей") + " шлюза");
            if (gateway.SessionExpiresUtc is { } expires)
            {
                parts.Add("сеанс до " + Format.Time(expires));
            }
        }

        if (speed is { } rate)
        {
            parts.Add(rate);
        }

        return new TunnelRow(tunnel.ProfileId)
        {
            Rate = speed,
            Name = tunnel.Name,
            Role = tunnel.Role,
            RoleText = RoleName(tunnel.Role),
            Protocol = VpnProtocols.Name(tunnel.Protocol),
            State = tunnel.Paused ? "Отключено" : StatusText.StateName(tunnel.State),
            Detail = string.Join(" · ", parts),
            Note = nothingRouted && !tunnel.Paused ? "на это подключение ничего не направлено" : null,
            Tone = tunnel.Paused ? StateTone.Neutral
                : tone == StateTone.Success && tunnel.Quality?.Degraded == true ? StateTone.Caution : tone,
            Paused = tunnel.Paused,
            IsAnchor = tunnel.IsAnchor,
        };
    }

    private static string RoleName(ProfileRole role) => role switch
    {
        ProfileRole.Primary => "опорное",
        ProfileRole.Secondary => "дополнительное",
        _ => "выключено",
    };
}
