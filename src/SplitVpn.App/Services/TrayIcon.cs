using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using CommunityToolkit.Mvvm.Input;
using H.NotifyIcon;
using H.NotifyIcon.Core;
using SplitVpn.App.ViewModels;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;

namespace SplitVpn.App.Services;

/// <summary>
/// Значок в трее: состояние цветом значка и текстом подсказки (не только цветом), основные команды,
/// включение и выключение подключений, уведомления о значимых сбоях.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly MainViewModel _main;
    private readonly TaskbarIcon _icon;
    private readonly Action _showWindow;
    private readonly MenuItem _state = new() { IsEnabled = false };
    private readonly MenuItem _connect = new() { Header = "Подключить" };
    private readonly MenuItem _disconnect = new() { Header = UiText.DisconnectKeepingProtection };
    private readonly MenuItem _restore = new() { Header = "Отключить и восстановить интернет" };
    // Пункт и включает выключенное подключение (дополнительным), и выключает дополнительное: название про оба действия.
    private readonly MenuItem _profiles = new() { Header = "Включить или выключить подключения" };

    /// <summary>
    /// «Экстренно выключить…» доступен всегда — и когда служба не отвечает: команда идёт мимо неё, с правами
    /// администратора. Когда программа выключена, пункт включает её.
    /// </summary>
    private readonly MenuItem _emergency = new();
    private string _currentIcon = "";
    private bool _filling;

    /// <summary>Последнее показанное уведомление: Windows показывает одно, и щелчок относится к нему.</summary>
    private AppNotification? _lastNotification;

    public TrayIcon(MainViewModel main, Action showWindow, Action exit)
    {
        _main = main;
        _showWindow = showWindow;
        _connect.Click += async (_, _) => await RunAsync(_main.ConnectCommand);
        _disconnect.Click += async (_, _) => await RunAsync(_main.DisconnectCommand);
        _restore.Click += async (_, _) =>
        {
            // Снятие защиты подтверждается: окно открывается, чтобы вопрос появился поверх него, а не где-то сбоку.
            if (_main.DisconnectAndRestoreCommand.CanExecute(null))
            {
                _showWindow();
            }

            await RunAsync(_main.DisconnectAndRestoreCommand);
        };
        _profiles.SubmenuOpened += async (_, e) =>
        {
            if (e.OriginalSource == _profiles)
            {
                await GuardAsync(FillProfilesAsync);
            }
        };
        _profiles.Items.Add(new MenuItem { Header = "…", IsEnabled = false });
        _emergency.Click += async (_, _) =>
        {
            // Подтверждение и итог видны в окне. Пока команда идёт, повторный выбор пункта только показывает окно.
            _showWindow();
            var emergency = _main.Emergency;
            await RunAsync(emergency.IsOff ? emergency.TurnOnCommand : emergency.TurnOffCommand);
        };

        var open = new MenuItem { Header = "Открыть «Раздельный VPN»", FontWeight = FontWeights.SemiBold };
        open.Click += (_, _) => showWindow();
        var quit = new MenuItem { Header = "Закрыть окно и значок (VPN и защита продолжат работать)" };
        quit.Click += (_, _) => exit();

        var menu = new ContextMenu();
        foreach (var item in new object[] { _state, new Separator(), _connect, _disconnect, _restore, _profiles, new Separator(), _emergency, new Separator(), open, quit })
        {
            menu.Items.Add(item);
        }

        _icon = new TaskbarIcon
        {
            ToolTipText = "Раздельный VPN",
            Icon = LoadIcon("app"),
            ContextMenu = menu,
            MenuActivation = PopupActivationMode.RightClick,
            NoLeftClickDelay = true,
            LeftClickCommand = new RelayCommand(showWindow),
        };
        // Щелчок по уведомлению открывает окно там, где нужно действие, а не на последней открытой странице.
        _icon.TrayBalloonTipClicked += (_, _) =>
        {
            if (_lastNotification is { } notification)
            {
                _main.OpenNotificationTarget(notification);
            }
            else
            {
                showWindow();
            }
        };
        _icon.ForceCreate(false);

        _main.StatusUpdated += Update;
        _main.PropertyChanged += OnMainChanged;
        _main.Emergency.PropertyChanged += OnEmergencyChanged;
        _main.Notify += ShowNotification;
        Update();
    }

    public void Dispose()
    {
        _main.StatusUpdated -= Update;
        _main.PropertyChanged -= OnMainChanged;
        _main.Emergency.PropertyChanged -= OnEmergencyChanged;
        _main.Notify -= ShowNotification;
        _icon.Dispose();
    }

    private void OnMainChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        // CanSendCommands меняется и без нового статуса: служба начала останавливаться или перестала отвечать.
        // CanDisconnect — ещё и когда идущая команда начала или закончила ждать дозвона.
        if (e.PropertyName is nameof(MainViewModel.IsBusy) or nameof(MainViewModel.CanSendCommands) or nameof(MainViewModel.CanDisconnect))
        {
            Update();
        }
    }

    private void OnEmergencyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(EmergencyViewModel.IsOff) or nameof(EmergencyViewModel.IsRunning))
        {
            Update();
        }
    }

    /// <summary>Команда из меню — те же правила, что у кнопок окна: пока идёт другая команда, не выполняется.</summary>
    private Task RunAsync(IAsyncRelayCommand command) =>
        GuardAsync(() => command.CanExecute(null) ? command.ExecuteAsync(null) : Task.CompletedTask);

    /// <summary>
    /// Обработчик пункта меню (async void): непредвиденная ошибка команды не уходит в общий обработчик без следа —
    /// она в журнале ошибок интерфейса, а человек видит уведомление, что команда не выполнена.
    /// </summary>
    private async Task GuardAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            App.RecordHandled(ex);
            ShowNotification(new AppNotification("Команда не выполнена",
                "Внутренняя ошибка интерфейса. Повторите из окна программы; подробности — в журнале ui-errors.log.",
                NotificationKind.Error, null));
        }
    }

    private void Update()
    {
        var status = _main.Status;
        var emergencyOff = _main.Emergency.IsOff;
        var iconName = status switch
        {
            _ when emergencyOff => "off",
            null => "blocked",
            { State: ConnectionState.Connected } => "connected",
            { State: ConnectionState.Error or ConnectionState.PartiallyApplied or ConnectionState.TrafficBlocked or ConnectionState.PasswordRequired } => "blocked",
            { Intent: Intent.Off } => "off",
            _ => "app",
        };
        try
        {
            if (iconName != _currentIcon)
            {
                // TaskbarIcon освобождает предыдущий значок при замене: каждый раз новый экземпляр.
                _icon.Icon = LoadIcon(iconName);
                _currentIcon = iconName;
            }

            _icon.ToolTipText = Tooltip(_main.StateText, status, emergencyOff);
        }
        catch (InvalidOperationException ex)
        {
            // Проводник перезапускается или область уведомлений недоступна: значок обновится при следующем состоянии,
            // а меню и остальные подписчики состояния не должны пострадать.
            SplitVpn.Core.Diagnostics.Verbose.Write("Ui", "значок в трее не обновлён: " + ex.Message);
        }

        _state.Header = _main.StateText;
        _emergency.Header = _main.Emergency.TrayActionText;
        AutomationProperties.SetName(_emergency, _main.Emergency.TrayActionText);
        _emergency.IsEnabled = true;
        // Как у кнопок окна: пока служба останавливается, пункты недоступны, а не молча ничего не делают.
        var ready = _main.CanSendCommands && !_main.IsBusy && !emergencyOff;
        var connected = MainViewModel.IsConnectedIntent(status);
        var error = status?.State == ConnectionState.Error;
        _connect.Header = error && connected ? "Повторить подключение" : "Подключить";
        _connect.IsEnabled = ready && (!connected || error);
        // Отключение доступно и пока идущая команда ждёт конца дозвона: оно прекращает это ожидание (как в окне).
        _disconnect.IsEnabled = _main.CanDisconnect && connected;
        _restore.IsEnabled = _main.CanDisconnect && MainViewModel.CanRestore(status);
        _profiles.IsEnabled = ready;
    }

    /// <summary>
    /// Подсказка значка ограничена 127 символами: состояние защиты ставится сразу после состояния,
    /// чтобы при обрезке терялись подробности маршрутов, а не главное.
    /// </summary>
    internal static string Tooltip(string stateText, StatusDto? status, bool emergencyOff = false)
    {
        if (emergencyOff)
        {
            // Пути трафика и «защита выключена» здесь лишние: программа выключена целиком.
            return "Раздельный VPN: " + UiText.EmergencyStateText.ToLowerInvariant();
        }

        // Туннелю AnyConnect нужен не пароль, а вход на шлюзе: подсказка говорит, что именно ждёт пользователя.
        if (status is { State: ConnectionState.PasswordRequired } && status.Tunnels.Any(t => t.SignIn is not null))
        {
            stateText = "Требуется вход";
        }

        var protection = status is null ? "" : status.ProtectionSuspended ? "защита снята" : status.ProtectionActive ? "защита включена" : "защита выключена";
        var text = "Раздельный VPN: " + stateText + (protection.Length > 0 ? ", " + protection : "");
        if (status is not null)
        {
            text += "\nРоссия → " + status.GeoTargetName + "\nОстальной интернет → " + status.DefaultTargetName;
        }

        return text.Length > 127 ? text[..126] + "…" : text;
    }

    /// <summary>
    /// Подменю подключений: отмечены включённые. Щелчок включает выключенное (дополнительным) или выключает
    /// дополнительное; опорное выключается на странице «Подключения», где видно, куда уйдёт его трафик.
    /// Отметка меняется только по ответу службы: список перечитывается при каждом открытии.
    /// </summary>
    private async Task FillProfilesAsync()
    {
        if (_filling)
        {
            return;
        }

        _filling = true;
        // Пока служба отвечает, в подменю не остаётся прошлый список: по нему нельзя понять, что он обновляется.
        _profiles.Items.Clear();
        _profiles.Items.Add(new MenuItem { Header = "Загрузка подключений…", IsEnabled = false });
        var items = new List<MenuItem>();
        try
        {
            var settings = await _main.Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            var paused = _main.Status?.Tunnels.Where(t => t.Paused).Select(t => t.ProfileId).ToHashSet() ?? [];
            foreach (var profile in settings.Profiles)
            {
                var suffix = profile.Role switch { ProfileRole.Primary => " (опорное)", ProfileRole.Secondary => " (дополнительное)", _ => "" }
                    + (paused.Contains(profile.Id) ? " — сейчас отключено" : "");
                var item = new MenuItem
                {
                    // Пункт меняет роль, то есть выключает совсем. Временное отключение — выключатель в строке
                    // на главной и на странице «Подключения»; здесь оно и помечается, чтобы смыслы не путались.
                    // Длинное имя сокращается многоточием (AccessText по-прежнему понимает «__» как «_»), полное — в подсказке.
                    Header = new AccessText { Text = UiText.MenuHeader(profile.Name) + suffix, MaxWidth = 360, TextTrimming = TextTrimming.CharacterEllipsis },
                    ToolTip = profile.Name + suffix,
                    IsChecked = profile.Role != ProfileRole.Off,
                    IsEnabled = profile.Role != ProfileRole.Primary,
                };
                ToolTipService.SetShowOnDisabled(item, true);
                AutomationProperties.SetName(item, profile.Name + suffix);
                var id = profile.Id;
                if (profile.Role == ProfileRole.Off)
                {
                    item.Click += async (_, _) => await GuardAsync(() => _main.SetProfileRoleAsync(id, ProfileRole.Secondary));
                }
                else
                {
                    // Выключение совсем — тот же путь, что на главной: подтверждение и перевод назначенных целей
                    // на прямой выход. Без этого служба отклоняет смену роли. Окно открывается, чтобы был виден итог.
                    item.Click += async (_, _) => await GuardAsync(() =>
                    {
                        _showWindow();
                        _main.NavigateTo(_main.Home);
                        return _main.Home.TurnOffProfileAsync(id);
                    });
                }
                items.Add(item);
            }

            if (items.Count == 0)
            {
                items.Add(new MenuItem { Header = "Подключений нет", IsEnabled = false });
            }
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException or IOException)
        {
            items = [new MenuItem { Header = "Служба недоступна", IsEnabled = false }];
        }
        finally
        {
            _filling = false;
        }

        // Замена списка — одним шагом после ответа: повторное открытие не удваивает пункты.
        _profiles.Items.Clear();
        foreach (var item in items)
        {
            _profiles.Items.Add(item);
        }
    }

    /// <summary>Значок нужного для трея размера: при масштабе 200 % это 32×32, а не растянутые 16×16.</summary>
    private static System.Drawing.Icon LoadIcon(string name)
    {
        using var stream = Application.GetResourceStream(new Uri($"pack://application:,,,/Assets/{name}.ico")).Stream;
        var scale = Application.Current.MainWindow is { } window ? System.Windows.Media.VisualTreeHelper.GetDpi(window).DpiScaleX : 1;
        var size = Math.Max(16, (int)Math.Round(SystemParameters.SmallIconWidth * scale));
        return new System.Drawing.Icon(stream, size, size);
    }

    /// <summary>Значок уведомления по его важности: обрыв и блокировка — предупреждение, ошибка — ошибка.</summary>
    internal static NotificationIcon IconFor(NotificationKind kind) => kind switch
    {
        NotificationKind.Error => NotificationIcon.Error,
        NotificationKind.Warning => NotificationIcon.Warning,
        _ => NotificationIcon.Info,
    };

    private void ShowNotification(AppNotification notification)
    {
        _lastNotification = notification;
        try
        {
            _icon.ShowNotification(notification.Title, notification.Text, IconFor(notification.Kind));
        }
        catch (InvalidOperationException ex)
        {
            SplitVpn.Core.Diagnostics.Verbose.Write("Ui", "Windows не показала уведомление: " + ex.Message);
        }
    }
}
