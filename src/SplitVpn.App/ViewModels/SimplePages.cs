using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using SplitVpn.App.Services;
using SplitVpn.Core.Diagnostics;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.Update;
using Wpf.Ui.Controls;

namespace SplitVpn.App.ViewModels;

/// <summary>Проверить адрес: решение политики, источник, ожидаемый и фактический интерфейс.</summary>
public sealed partial class CheckAddressViewModel(MainViewModel main) : PageViewModel(main, "Проверить адрес", SymbolRegular.Search24)
{
    public ObservableCollection<AddressCheckItem> Results { get; } = [];

    [ObservableProperty]
    private string _query = "";

    [ObservableProperty]
    private string? _note;

    [RelayCommand]
    private Task CheckAsync() => RunAsync(async () =>
    {
        Results.Clear();
        Note = null;
        if (string.IsNullOrWhiteSpace(Query))
        {
            return;
        }

        var result = await Service.RequestAsync<AddressCheckDto>(new CheckAddressRequest(Query.Trim()));
        foreach (var item in result.Items)
        {
            Results.Add(item);
        }

        Note = result.Note;
    });

    public static string DecisionText(string decision) => decision switch
    {
        "Direct" => "Напрямую",
        "Vpn" => "Через VPN",
        "Block" => "Заблокировано",
        "Local" => "Локальная сеть",
        "Server" => "Сервер VPN",
        // Служба новее приложения прислала решение, которого интерфейс не знает: служебное имя пользователю не показываем.
        _ => "Неизвестное решение",
    };
}

/// <summary>Защита и DNS: режим при обрыве, прямой DNS при обрыве, локальный доступ и суффиксы.</summary>
public sealed partial class ProtectionViewModel(MainViewModel main) : PageViewModel(main, "Защита и DNS", SymbolRegular.ShieldCheckmark24)
{
    private static readonly HashSet<string> Edited =
        [nameof(OutageMode), nameof(DnsDirectOnOutage), nameof(LocalAccess), nameof(BlockForwarding), nameof(TrustOverlayAdapters), nameof(LocalSuffixes), nameof(LocalDnsServer), nameof(UpstreamDns)];

    private bool _loading;

    /// <summary>
    /// Поля, изменённые пользователем: поздний ответ службы их не перезаписывает, а сохранение отправляет
    /// только их. Остальные поля берутся из настроек службы, а не со страницы: если загрузка не удалась,
    /// на странице значения по умолчанию, и сохранение одной правки не должно затирать ими настройки.
    /// </summary>
    private readonly Dictionary<string, int> _touched = [];

    /// <summary>Настройки хотя бы раз получены от службы: до этого страница догружает их при каждом открытии.</summary>
    private bool _loaded;

    /// <summary>Есть несохранённые правки: при возврате на страницу они не перезаписываются настройками службы.</summary>
    [ObservableProperty]
    private bool _dirty;

    public override bool HasUnsavedChanges => Dirty;

    [ObservableProperty]
    private OutageMode _outageMode;

    [ObservableProperty]
    private bool _dnsDirectOnOutage;

    [ObservableProperty]
    private bool _localAccess = true;

    [ObservableProperty]
    private bool _blockForwarding;

    [ObservableProperty]
    private bool _trustOverlayAdapters = true;

    /// <summary>Адаптеры с адресом, кроме основного: каждому можно доверить весь его трафик.</summary>
    public ObservableCollection<TrustedAdapterItem> Adapters { get; } = [];

    private readonly Dictionary<Guid, (bool Trusted, int Generation)> _adapterEdits = [];

    [ObservableProperty]
    private string _localSuffixes = "";

    [ObservableProperty]
    private string _localDnsServer = "";

    [ObservableProperty]
    private string _upstreamDns = "";

    public bool BlockVpnTraffic
    {
        get => OutageMode == OutageMode.BlockVpnTraffic;
        set { if (value) { OutageMode = OutageMode.BlockVpnTraffic; } }
    }

    public bool BlockAllPublic
    {
        get => OutageMode == OutageMode.BlockAllPublic;
        set { if (value) { OutageMode = OutageMode.BlockAllPublic; } }
    }

    public bool AllowAll
    {
        get => OutageMode == OutageMode.AllowAll;
        set { if (value) { OutageMode = OutageMode.AllowAll; } }
    }

    partial void OnOutageModeChanged(OutageMode value)
    {
        OnPropertyChanged(nameof(BlockVpnTraffic));
        OnPropertyChanged(nameof(BlockAllPublic));
        OnPropertyChanged(nameof(AllowAll));
    }

    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (!_loading && e.PropertyName is { } name && Edited.Contains(name))
        {
            NoteEdit();
            _touched[name] = EditGeneration;
            Dirty = true;
        }
    }

    /// <summary>
    /// Загрузка из службы. Поля, которые пользователь успел изменить, пока шёл запрос, остаются как есть:
    /// ответ заполняет только нетронутые, а отметка несохранённых правок сохраняется.
    /// </summary>
    public override Task OnOpenedAsync() => Dirty && _loaded ? Task.CompletedTask : RunAsync(async () =>
    {
        if (!Dirty)
        {
            _touched.Clear();
        }

        var s = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var adapters = await Service.RequestAsync<List<AdapterDto>>(new GetAdaptersRequest());
        _loaded = true;
        _loading = true;
        try
        {
            Load(nameof(OutageMode), () => OutageMode = s.OutageMode);
            Load(nameof(DnsDirectOnOutage), () => DnsDirectOnOutage = s.DnsDirectOnOutage);
            Load(nameof(LocalAccess), () => LocalAccess = s.LocalAccess);
            Load(nameof(BlockForwarding), () => BlockForwarding = s.BlockForwarding);
            Load(nameof(TrustOverlayAdapters), () => TrustOverlayAdapters = s.TrustOverlayAdapters);
            Load(nameof(Adapters), () =>
            {
                Adapters.Clear();
                foreach (var adapter in adapters.Where(a => !a.IsPrimary))
                {
                    var item = new TrustedAdapterItem(adapter, s.TrustedAdapters.Contains(adapter.InterfaceGuid));
                    item.PropertyChanged += (_, _) => OnAdapterEdited(item);
                    Adapters.Add(item);
                }
            });
            Load(nameof(LocalSuffixes), () => LocalSuffixes = string.Join(", ", s.LocalDnsSuffixes));
            Load(nameof(LocalDnsServer), () => LocalDnsServer = s.LocalDnsServer ?? "");
            Load(nameof(UpstreamDns), () => UpstreamDns = string.Join(", ", s.UpstreamDns));
        }
        finally
        {
            _loading = false;
        }
    });

    private void Load(string name, Action apply)
    {
        if (!_touched.ContainsKey(name))
        {
            apply();
        }
    }

    private void OnAdapterEdited(TrustedAdapterItem item)
    {
        if (!_loading)
        {
            NoteEdit();
            _touched[nameof(Adapters)] = EditGeneration;
            _adapterEdits[item.InterfaceGuid] = (item.IsTrusted, EditGeneration);
            Dirty = true;
        }
    }

    [RelayCommand]
    private Task SaveAsync() => RunAsync(async () =>
    {
        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());

        var outageMode = Mine(nameof(OutageMode), OutageMode, fresh.OutageMode);

        // Переход к «Разрешить всё напрямую» ослабляет защиту: при обрыве трафик пойдёт мимо туннеля.
        if (outageMode == OutageMode.AllowAll && fresh.OutageMode != OutageMode.AllowAll)
        {
            if (!await Main.Confirm("Отключить защиту при обрыве?",
                "При обрыве VPN весь трафик пойдёт напрямую через провайдера, без защиты: иностранные адреса перестанут блокироваться.",
                "Отключить защиту"))
            {
                return null;
            }

            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            outageMode = Mine(nameof(OutageMode), OutageMode, fresh.OutageMode);
        }

        // Правки, сделанные после сборки запроса, в него не попали: отметка несохранённых правок остаётся.
        var edits = EditGeneration;
        await Service.CommandAsync(new SaveSettingsRequest(fresh with
        {
            OutageMode = outageMode,
            DnsDirectOnOutage = Mine(nameof(DnsDirectOnOutage), DnsDirectOnOutage, fresh.DnsDirectOnOutage),
            LocalAccess = Mine(nameof(LocalAccess), LocalAccess, fresh.LocalAccess),
            BlockForwarding = Mine(nameof(BlockForwarding), BlockForwarding, fresh.BlockForwarding),
            TrustOverlayAdapters = Mine(nameof(TrustOverlayAdapters), TrustOverlayAdapters, fresh.TrustOverlayAdapters),
            TrustedAdapters = [.. fresh.TrustedAdapters.Where(id => !_adapterEdits.ContainsKey(id)), .. _adapterEdits.Where(a => a.Value.Trusted).Select(a => a.Key)],
            LocalDnsSuffixes = Mine(nameof(LocalSuffixes), SplitList(LocalSuffixes), fresh.LocalDnsSuffixes),
            LocalDnsServer = Mine(nameof(LocalDnsServer), string.IsNullOrWhiteSpace(LocalDnsServer) ? null : LocalDnsServer.Trim(), fresh.LocalDnsServer),
            UpstreamDns = Mine(nameof(UpstreamDns), SplitList(UpstreamDns), fresh.UpstreamDns),
        }, SettingsSerializer.Revision(fresh)));
        foreach (var id in _adapterEdits.Where(a => a.Value.Generation <= edits).Select(a => a.Key).ToArray())
        {
            _adapterEdits.Remove(id);
        }

        AcceptSavedEdits(_touched, edits);
        Dirty = _touched.Count > 0;

        return "Сохранено и применено.";
    });

    /// <summary>Значение поля для сохранения: изменённое пользователем - со страницы, иначе - из настроек службы.</summary>
    private T Mine<T>(string name, T mine, T saved) => _touched.ContainsKey(name) ? mine : saved;

    internal static List<string> SplitList(string text) =>
        text.Split([',', ';', ' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
}

/// <summary>Адаптер в списке доверенных на странице «Защита и DNS».</summary>
public sealed partial class TrustedAdapterItem(AdapterDto adapter, bool isTrusted) : ObservableObject
{
    public Guid InterfaceGuid { get; } = adapter.InterfaceGuid;

    public string Name { get; } = adapter.Name;

    public string Description { get; } = adapter.Description;

    /// <summary>Подпись флажка: щелчок по имени тоже переключает доверие.</summary>
    public string Caption => string.IsNullOrWhiteSpace(Description) || Description == Name ? Name : $"{Name} — {Description}";

    /// <summary>Распознан как виртуальная сеть: доверен и без отметки, пока включён переключатель.</summary>
    public bool IsOverlay { get; } = adapter.IsOverlay;

    [ObservableProperty]
    private bool _isTrusted = isTrusted;
}

/// <summary>Настройки: автозапуск, автоподключение, тема, уведомления, обновление базы.</summary>
public sealed partial class SettingsViewModel(MainViewModel main) : PageViewModel(main, "Настройки", SymbolRegular.Settings24)
{
    public static IReadOnlyList<ChoiceItem<ThemeChoice>> Themes { get; } =
        [new(ThemeChoice.System, "Как в системе"), new(ThemeChoice.Light, "Светлая"), new(ThemeChoice.Dark, "Тёмная")];

    public static IReadOnlyList<ChoiceItem<int>> Intervals { get; } = [new(1, "Каждый день"), new(3, "Раз в 3 дня"), new(7, "Раз в неделю")];

    public static IReadOnlyList<ChoiceItem<GeoSourceKind>> Sources { get; } =
        [new(GeoSourceKind.Loyalsoldier, "Loyalsoldier (GeoLite2, страна использования)"), new(GeoSourceKind.Ipverse, "ipverse (страна регистрации)"), new(GeoSourceKind.CustomUrl, "Свой адрес (HTTPS)")];

    /// <summary>Варианты свёртки списка обхода; число маршрутов указано для списка ReFilter на ноябрь 2026.</summary>
    public static IReadOnlyList<ChoiceItem<int>> AggregatePrefixes { get; } =
    [
        new(BypassAggregation.Off, "Не объединять: адрес в адрес, больше всего маршрутов"),
        new(24, "Подсети до /24: около 8 500 маршрутов"),
        new(20, "Подсети до /20: около 6 200 маршрутов"),
        new(18, "Подсети до /18: около 5 100 маршрутов (рекомендуется)"),
        new(BypassAggregation.MinPrefix, "Подсети до /16: около 4 500 маршрутов"),
    ];

    private static readonly HashSet<string> Edited =
        [nameof(AutoConnect), nameof(SequentialDial), nameof(GeoAutoUpdate), nameof(GeoInterval), nameof(GeoSource), nameof(GeoCustomUrl), nameof(DeferOnMetered), nameof(GeoMirrors),
            nameof(BypassAutoUpdate), nameof(BypassInterval), nameof(BypassAggregatePrefix),
            nameof(AppAutoCheck), nameof(AppAutoDownload), nameof(AppInterval)];

    private bool _loading;

    /// <summary>
    /// Поля, изменённые пользователем: поздний ответ службы их не перезаписывает, а сохранение отправляет
    /// только их, остальные берутся из настроек службы (см. <see cref="ProtectionViewModel"/>).
    /// </summary>
    private readonly Dictionary<string, int> _touched = [];

    /// <summary>Настройки хотя бы раз получены от службы: до этого страница догружает их при каждом открытии.</summary>
    private bool _loaded;

    /// <summary>Есть несохранённые правки настроек службы (настройки интерфейса сохраняются сразу).</summary>
    [ObservableProperty]
    private bool _dirty;

    public override bool HasUnsavedChanges => Dirty;

    [ObservableProperty]
    private bool _autostart;

    /// <summary>Есть включённое подключение Cisco AnyConnect: без автозапуска интерфейса его вход после перезагрузки не начнётся.</summary>
    [ObservableProperty]
    private bool _anyConnectNeedsAutostart;

    private bool _hasActiveAnyConnect;

    [ObservableProperty]
    private bool _autoConnect;

    /// <summary>Поднимать подключения по очереди в порядке списка «Подключений», а не все сразу.</summary>
    [ObservableProperty]
    private bool _sequentialDial;

    [ObservableProperty]
    private ThemeChoice _theme;

    [ObservableProperty]
    private bool _notifications;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowCustomUrl))]
    private bool _showAdvanced;

    [ObservableProperty]
    private bool _geoAutoUpdate;

    [ObservableProperty]
    private int _geoInterval = 1;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowCustomUrl))]
    private GeoSourceKind _geoSource;

    /// <summary>Поле своего адреса видно и тогда, когда выбран источник «Свой адрес»: иначе его негде заполнить.</summary>
    public bool ShowCustomUrl => ShowAdvanced || GeoSource == GeoSourceKind.CustomUrl;

    [ObservableProperty]
    private string _geoCustomUrl = "";

    [ObservableProperty]
    private bool _deferOnMetered;

    /// <summary>Обновление списка обхода блокировок: источник у него один, настраиваются срок и автообновление.</summary>
    [ObservableProperty]
    private bool _bypassAutoUpdate;

    [ObservableProperty]
    private int _bypassInterval = 1;

    /// <summary>
    /// Самая широкая подсеть, в которую сворачиваются адреса списка обхода: меньше маршрутов и фильтров,
    /// зато больше чужих адресов из тех же подсетей идёт туда же, куда список. Значение не из списка
    /// вариантов (правка файла вручную) сохраняется как есть, пока пользователь не выберет другое.
    /// </summary>
    [ObservableProperty]
    private int _bypassAggregatePrefix = BypassAggregation.DefaultPrefix;

    [ObservableProperty]
    private string _geoMirrors = "";

    /// <summary>Обновление самой программы: проверка по расписанию и заблаговременная загрузка установщика.</summary>
    [ObservableProperty]
    private bool _appAutoCheck = true;

    [ObservableProperty]
    private bool _appAutoDownload = true;

    [ObservableProperty]
    private int _appInterval = 1;

    /// <summary>Значения интерфейса из настроек пользователя без повторного сохранения и применения.</summary>
    public void LoadPreferences(UiPreferences preferences)
    {
        _loading = true;
        try
        {
            Autostart = Services.Autostart.IsEnabled;
            Theme = preferences.Theme;
            Notifications = preferences.Notifications;
            ShowAdvanced = preferences.ShowAdvanced;
        }
        finally
        {
            _loading = false;
        }
    }

    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (!_loading && e.PropertyName is { } name && Edited.Contains(name))
        {
            NoteEdit();
            _touched[name] = EditGeneration;
            Dirty = true;
        }
    }

    public override Task OnOpenedAsync() => RunAsync(async () =>
    {
        LoadPreferences(Main.Preferences);
        if (Dirty && _loaded)
        {
            return;
        }

        // Поля, изменённые, пока шёл запрос или до первой удачной загрузки, остаются как есть: ответ
        // заполняет только нетронутые.
        if (!Dirty)
        {
            _touched.Clear();
        }

        var s = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        _loaded = true;
        _loading = true;
        try
        {
            Load(nameof(AutoConnect), () => AutoConnect = s.AutoConnect);
            Load(nameof(SequentialDial), () => SequentialDial = s.SequentialDial);
            Load(nameof(GeoAutoUpdate), () => GeoAutoUpdate = s.GeoUpdate.AutoUpdate);
            Load(nameof(GeoInterval), () => GeoInterval = s.GeoUpdate.IntervalDays);
            Load(nameof(GeoSource), () => GeoSource = s.GeoUpdate.Source);
            Load(nameof(GeoCustomUrl), () => GeoCustomUrl = s.GeoUpdate.CustomUrl ?? "");
            Load(nameof(DeferOnMetered), () => DeferOnMetered = s.GeoUpdate.DeferOnMetered);
            Load(nameof(GeoMirrors), () => GeoMirrors = string.Join(Environment.NewLine, s.GeoUpdate.Mirrors));
            Load(nameof(BypassAutoUpdate), () => BypassAutoUpdate = s.BypassUpdate.AutoUpdate);
            Load(nameof(BypassInterval), () => BypassInterval = s.BypassUpdate.IntervalDays);
            Load(nameof(BypassAggregatePrefix), () => BypassAggregatePrefix = s.BypassAggregatePrefix);
            Load(nameof(AppAutoCheck), () => AppAutoCheck = s.AppUpdate.AutoCheck);
            Load(nameof(AppAutoDownload), () => AppAutoDownload = s.AppUpdate.AutoDownload);
            Load(nameof(AppInterval), () => AppInterval = s.AppUpdate.IntervalDays);
            _hasActiveAnyConnect = s.Profiles.Any(p => p.Protocol == VpnProtocol.AnyConnect && p.Role != ProfileRole.Off);
            AnyConnectNeedsAutostart = _hasActiveAnyConnect && !Autostart;
        }
        finally
        {
            _loading = false;
        }
    });

    private void Load(string name, Action apply)
    {
        if (!_touched.ContainsKey(name))
        {
            apply();
        }
    }

    partial void OnThemeChanged(ThemeChoice value)
    {
        if (_loading)
        {
            return;
        }

        Main.SavePreferences(Main.Preferences with { Theme = value });
    }

    partial void OnAutostartChanged(bool value)
    {
        AnyConnectNeedsAutostart = _hasActiveAnyConnect && !value;
        if (_loading)
        {
            return;
        }

        try
        {
            Services.Autostart.Set(value);
        }
        catch (IOException ex)
        {
            Verbose.Write("Ui", "автозапуск не изменён: " + ex.Message);
            ShowMessage("Не удалось изменить запуск при входе в Windows: Windows не разрешила изменить запись автозапуска. Повторите позже.", isError: true);
            // Переключатель возвращается к фактическому состоянию реестра.
            _loading = true;
            try
            {
                Autostart = Services.Autostart.IsEnabled;
            }
            finally
            {
                _loading = false;
            }
        }
    }

    partial void OnNotificationsChanged(bool value)
    {
        if (!_loading)
        {
            Main.SavePreferences(Main.Preferences with { Notifications = value });
        }
    }

    partial void OnShowAdvancedChanged(bool value)
    {
        if (!_loading)
        {
            Main.SavePreferences(Main.Preferences with { ShowAdvanced = value });
        }
    }

    [RelayCommand]
    private Task SaveAsync() => RunAsync(async () =>
    {
        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());

        // Правки, сделанные после сборки запроса, в него не попали: отметка несохранённых правок остаётся.
        var edits = EditGeneration;
        await Service.CommandAsync(new SaveSettingsRequest(fresh with
        {
            AutoConnect = Mine(nameof(AutoConnect), AutoConnect, fresh.AutoConnect),
            SequentialDial = Mine(nameof(SequentialDial), SequentialDial, fresh.SequentialDial),
            BypassAggregatePrefix = Mine(nameof(BypassAggregatePrefix), BypassAggregatePrefix, fresh.BypassAggregatePrefix),
            GeoUpdate = fresh.GeoUpdate with
            {
                AutoUpdate = Mine(nameof(GeoAutoUpdate), GeoAutoUpdate, fresh.GeoUpdate.AutoUpdate),
                IntervalDays = Mine(nameof(GeoInterval), GeoInterval, fresh.GeoUpdate.IntervalDays),
                Source = Mine(nameof(GeoSource), GeoSource, fresh.GeoUpdate.Source),
                CustomUrl = Mine(nameof(GeoCustomUrl), string.IsNullOrWhiteSpace(GeoCustomUrl) ? null : GeoCustomUrl.Trim(), fresh.GeoUpdate.CustomUrl),
                DeferOnMetered = Mine(nameof(DeferOnMetered), DeferOnMetered, fresh.GeoUpdate.DeferOnMetered),
                Mirrors = Mine(nameof(GeoMirrors), GeoMirrors.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList(), fresh.GeoUpdate.Mirrors),
            },
            BypassUpdate = fresh.BypassUpdate with
            {
                AutoUpdate = Mine(nameof(BypassAutoUpdate), BypassAutoUpdate, fresh.BypassUpdate.AutoUpdate),
                IntervalDays = Mine(nameof(BypassInterval), BypassInterval, fresh.BypassUpdate.IntervalDays),
            },
            AppUpdate = fresh.AppUpdate with
            {
                AutoCheck = Mine(nameof(AppAutoCheck), AppAutoCheck, fresh.AppUpdate.AutoCheck),
                AutoDownload = Mine(nameof(AppAutoDownload), AppAutoDownload, fresh.AppUpdate.AutoDownload),
                IntervalDays = Mine(nameof(AppInterval), AppInterval, fresh.AppUpdate.IntervalDays),
            },
        }, SettingsSerializer.Revision(fresh)));
        AcceptSavedEdits(_touched, edits);
        Dirty = _touched.Count > 0;
    }, "Сохранено.");

    /// <summary>Значение поля для сохранения: изменённое пользователем - со страницы, иначе - из настроек службы.</summary>
    private T Mine<T>(string name, T mine, T saved) => _touched.ContainsKey(name) ? mine : saved;
}

/// <summary>Диагностика: события службы, отчёт с маскированием, восстановление сети.</summary>
public sealed partial class DiagnosticsViewModel(MainViewModel main) : PageViewModel(main, "Диагностика", SymbolRegular.Pulse24)
{
    [ObservableProperty] private string _leakReport = "";

    [RelayCommand]
    private Task CheckLeaksAsync() => RunAsync(async () =>
    {
        LeakReport = "";
        var report = await Service.RequestAsync<LeakAudit>(new GetLeakAuditRequest());
        LeakReport = string.Join(Environment.NewLine, report.Lines);
        return null;
    });

    private readonly HashSet<long> _ids = [];
    private long _lastEventId;
    private bool _loadingEvents;

    /// <summary>Номер чтения журнала с начала: ответ, запрошенный до сброса списка, к новому списку не относится.</summary>
    private int _eventsGeneration;

    /// <summary>Подгрузку попросили, пока шла предыдущая: она повторяется сразу после неё.</summary>
    private bool _eventsReloadPending;

    /// <summary>
    /// Связь со службой терялась: служба могла перезапуститься и нумеровать события заново с 1. Первый ответ после
    /// этого заменяет весь список, а не дополняет его: иначе события нового экземпляра с номерами старых не показались бы.
    /// </summary>
    private bool _replaceEvents;

    /// <summary>Журнал событий: новые вставляются в начало того же списка, прокрутка не сбрасывается.</summary>
    public EventJournal Journal { get; } = new();

    /// <summary>Видимые события, новые первыми.</summary>
    public ObservableCollection<ServiceEvent> Events => Journal.Visible;

    /// <summary>«Только ошибки и предупреждения».</summary>
    public bool OnlyProblems
    {
        get => Journal.OnlyProblems;
        set
        {
            if (Journal.OnlyProblems != value)
            {
                Journal.OnlyProblems = value;
                OnPropertyChanged();
            }
        }
    }

    [RelayCommand]
    private void CopyEvent(ServiceEvent? item)
    {
        if (item is not null)
        {
            CopyText(EventJournal.Format(item), null);
        }
    }

    [RelayCommand]
    private void CopyAllEvents() => CopyText(Journal.FormatVisible(), $"Скопировано событий: {Events.Count}.");

    private void CopyText(string text, string? done)
    {
        if (text.Length == 0)
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
            if (done is not null)
            {
                ShowMessage(done, isError: false);
            }
        }
        catch (System.Runtime.InteropServices.ExternalException ex)
        {
            Verbose.Write("Ui", "буфер обмена недоступен: " + ex.Message);
            ShowError(HomeViewModel.ClipboardBusy);
        }
    }

    [ObservableProperty]
    private bool _maskReport = true;

    /// <summary>Сроки подробного журнала; по умолчанию — 4 часа: хватает, чтобы выйти, войти другим пользователем и вернуться.</summary>
    private static readonly VerboseDuration[] Durations = [new("1 час", 60), new("4 часа", 240), new("24 часа", 1440)];

    public IReadOnlyList<VerboseDuration> VerboseDurations { get; } = Durations;

    /// <summary>Срок режима на момент последнего обновления страницы.</summary>
    private DateTimeOffset? _verboseUntil = UiVerbose.Until;

    [ObservableProperty]
    private VerboseDuration? _selectedVerboseDuration = Durations[1];

    public bool VerboseOn => _verboseUntil is not null;

    /// <summary>Повторное включение задаёт новый срок от текущего момента.</summary>
    public string VerboseActionText => VerboseOn ? "Продлить" : "Включить";

    public string VerboseDescription => _verboseUntil is { } until
        ? $"Включён до {until.ToLocalTime():dd.MM HH:mm} (осталось {Remaining(until - DateTimeOffset.UtcNow)}). Служба и интерфейсы всех пользователей пишут подробности; AnyConnect — после переподключения"
        : "Выключен. Включите, повторите проблему (например, войдите другим пользователем), затем соберите архив. Выключится сам";

    private static string Remaining(TimeSpan left) => left.TotalHours >= 1
        ? $"{(int)left.TotalHours} ч {left.Minutes} мин"
        : $"{Math.Max(1, (int)Math.Ceiling(left.TotalMinutes))} мин";

    [RelayCommand]
    private Task EnableVerboseAsync() => RunAsync(async () =>
    {
        var minutes = (SelectedVerboseDuration ?? Durations[1]).Minutes;
        var until = await Service.RequestAsync<DateTimeOffset?>(new SetVerboseLoggingRequest(minutes));
        UiVerbose.Apply(until);
        RefreshVerbose();
        return until is { } value ? $"Подробный журнал включён до {value.ToLocalTime():dd.MM HH:mm}." : null;
    });

    [RelayCommand]
    private Task DisableVerboseAsync() => RunAsync(async () =>
    {
        await Service.RequestAsync<DateTimeOffset?>(new SetVerboseLoggingRequest(0));
        UiVerbose.Apply(null);
        RefreshVerbose();
        return "Подробный журнал выключен.";
    });

    /// <summary>
    /// Архив для разбора на рабочий стол. Служба отдаёт свою часть, интерфейс добавляет свои файлы. Если служба
    /// недоступна или отказала (другой пользователь без прав), архив всё равно собирается — с причиной отказа.
    /// </summary>
    [RelayCommand]
    private Task CollectArchiveAsync() => RunAsync(async () =>
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), DiagnosticsArchive.DefaultFileName(DateTimeOffset.Now));
        var files = DiagnosticsArchive.UserFiles().Append(new ArchiveFile("ui/environment.json", Text: ClientEnvironment.Json(new Dictionary<string, string?>
        {
            ["client"] = "SplitVpn.App " + typeof(DiagnosticsViewModel).Assembly.GetName().Version,
            ["serviceAvailable"] = Main.ServiceAvailable ? "да" : "нет",
            ["serviceUnavailableReason"] = Main.UnavailableReason?.ToString(),
            ["serviceError"] = Main.ServiceError,
            ["autostartThisCopy"] = Autostart.IsEnabled ? "да" : "нет",
        }))).ToList();
        var progress = new Progress<string>(text => ShowMessage(text, isError: false));
        ArchiveResult result;
        try
        {
            // Упаковка — секунды работы с диском и сжатия: вне потока интерфейса, иначе окно замирает.
            result = await Task.Run(() => DiagnosticsArchive.BuildAsync((request, token) => Service.SendAsync(request, token), files, path, progress, CancellationToken.None));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Рабочий стол недоступен для записи (политика, OneDrive): пусть пользователь выберет место сам.
            Verbose.Write("Ui", "архив на рабочий стол не записан: " + ex.GetType().Name + " «" + ex.Message + "»");
            var dialog = new SaveFileDialog { FileName = Path.GetFileName(path), Filter = "Архив ZIP|*.zip" };
            if (dialog.ShowDialog() != true)
            {
                return "Архив не сохранён: на рабочий стол записать не удалось, а другое место не выбрано.";
            }

            try
            {
                result = await Task.Run(() => DiagnosticsArchive.BuildAsync((request, token) => Service.SendAsync(request, token), files, dialog.FileName, progress, CancellationToken.None));
            }
            catch (Exception again) when (again is IOException or UnauthorizedAccessException)
            {
                throw new UserFacingException(UiText.FileError(again, dialog.FileName, writing: true), again);
            }
        }

        try { Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{result.Path}\"") { UseShellExecute = true }); }
        catch (System.ComponentModel.Win32Exception) { /* Архив сохранён, путь показан в сообщении ниже. */ }
        var text = $"Архив сохранён: {result.Path}. " + ArchivePrivacyNote
            + (result.Problems.Count == 0 ? "" : $" Замечаний при сборе: {result.Problems.Count}; подробности в манифесте архива.");
        if (result.ServiceIncluded)
        {
            return text;
        }

        // Без части службы архив почти бесполезен для разбора: это предупреждение, а не обычная строка итога.
        ShowMessage("Архив неполный: журналов и состояния службы в нём нет. "
            + (Main.UnavailableReason != ServiceUnavailableReason.NotRunning
                ? "Служба не передала свою часть (" + (result.ServiceMissingReason ?? "причина в service-missing.txt") + "). Если она отказала в доступе, соберите архив под администратором; если не ответила, повторите сбор."
                : "Служба не запущена: запустите её кнопкой «Запустить службу» выше и соберите архив ещё раз.")
            + " " + text, isError: true);
        return null;
    });

    /// <summary>
    /// Что, кроме паролей, лежит в архиве: адреса серверов из телефонной книги и состояния, имена пользователей
    /// в путях и манифесте, а в подробном журнале - запрошенные имена сайтов (Dns.Query).
    /// </summary>
    internal const string ArchivePrivacyNote =
        "Паролей в нём нет, но есть адреса VPN-серверов, имена подключений, сетевые адреса компьютера и имя пользователя Windows, "
        + "а при включённом подробном журнале — имена открывавшихся сайтов. Передавайте архив только тому, кто будет разбирать проблему.";

    private void RefreshVerbose()
    {
        _verboseUntil = UiVerbose.Until;
        OnPropertyChanged(nameof(VerboseOn));
        OnPropertyChanged(nameof(VerboseActionText));
        OnPropertyChanged(nameof(VerboseDescription));
    }

    /// <summary>При открытии журнал читается целиком: служба могла перезапуститься и нумеровать события заново.</summary>
    public override Task OnOpenedAsync() => RunAsync(() =>
    {
        _eventsGeneration++;
        _lastEventId = 0;
        _ids.Clear();
        Journal.Clear();
        return LoadEventsAsync();
    });

    /// <summary>Пока предыдущая подгрузка не вернулась, новая не начинается: иначе список чистится посреди вставки.</summary>
    private async Task LoadEventsAsync()
    {
        if (_loadingEvents)
        {
            // Повторное открытие страницы сбросило список, пока шла подгрузка: без повтора полное чтение потерялось бы,
            // а ответ прежнего запроса (только новые события) остался бы единственным содержимым списка.
            _eventsReloadPending = true;
            return;
        }

        _loadingEvents = true;
        try
        {
            do
            {
                _eventsReloadPending = false;
                var generation = _eventsGeneration;
                var events = await Service.RequestAsync<List<ServiceEvent>>(new GetEventsRequest(_lastEventId));
                if (generation != _eventsGeneration)
                {
                    _eventsReloadPending = true;
                    continue;
                }

                if (_replaceEvents || (events.Count > 0 && (events[0].Id <= _lastEventId || (_lastEventId != 0 && (events[0].Id >> 32) != (_lastEventId >> 32)))))
                {
                    // Служба перезапущена: журнал нумеруется заново.
                    Journal.Clear();
                    _ids.Clear();
                    _lastEventId = 0;
                    _replaceEvents = false;
                }

                var added = events.Where(e => _ids.Add(e.Id)).OrderByDescending(e => e.Id).ToList();
                if (added.Count > 0)
                {
                    _lastEventId = Math.Max(_lastEventId, added[0].Id);
                    Journal.Prepend(added);
                    _ids.IntersectWith(Journal.Ids);
                }
            }
            while (_eventsReloadPending);
        }
        finally
        {
            _loadingEvents = false;
        }
    }

    /// <summary>
    /// Подгрузка на каждом опросе: недоступность службы видна баннером в шапке, сообщение страницы она не занимает
    /// и брошенную задачу с исключением не оставляет.
    /// </summary>
    private async Task LoadEventsQuietlyAsync()
    {
        try
        {
            await LoadEventsAsync();
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            // Журнал догрузится на следующем опросе.
        }
    }

    [RelayCommand]
    private Task ExportReportAsync() => RunAsync(async () =>
    {
        var dialog = new SaveFileDialog { FileName = $"splitvpn-отчёт-{DateTime.Now:yyyyMMdd-HHmm}.json", Filter = "JSON|*.json" };
        if (dialog.ShowDialog() != true)
        {
            return null;
        }

        var report = await Service.RequestAsync<string>(new ExportReportRequest(MaskReport));
        await WriteUserFileAsync(dialog.FileName, IndentReport(report));
        return "Отчёт сохранён.";
    });

    /// <summary>Служба присылает отчёт компактным, чтобы он поместился в кадр канала; в файл он пишется с отступами.</summary>
    internal static string IndentReport(string report)
    {
        try
        {
            return System.Text.Json.Nodes.JsonNode.Parse(report)?.ToJsonString(Core.Settings.JsonDefaults.Options) ?? report;
        }
        catch (System.Text.Json.JsonException)
        {
            return report;
        }
    }

    /// <summary>
    /// «Экстренно выключить» в «Диагностике» — та же команда, что в меню трея и на ярлыке: одно подтверждение и окно UAC,
    /// без обращения к службе (<see cref="EmergencyViewModel"/>).
    /// </summary>
    public EmergencyViewModel Emergency => Main.Emergency;

    /// <summary>
    /// Кнопка «Запустить службу» видна, когда канал службы не открывается. После экстренного выключения — нет: программу
    /// включает «Включить программу». Не установленная служба даёт ту же причину, но запускать нечего: окно UAC
    /// закончилось бы заведомым отказом, а баннер советует переустановить программу.
    /// </summary>
    public bool CanStartService => Main.UnavailableReason == ServiceUnavailableReason.NotRunning && !Main.Emergency.IsOff
        && !Main.ServiceHost.IsNotInstalled;

    /// <summary>Сменились экстренное выключение или состояние службы Windows: доступность «Запустить службу» тоже.</summary>
    internal void OnEmergencyChanged() => OnPropertyChanged(nameof(CanStartService));

    /// <summary>Сеансы AnyConnect: транспорт, MTU, срок сеанса, сети и DNS шлюза. Cookie и токены сюда не попадают.</summary>
    public ObservableCollection<GatewaySessionRow> GatewaySessions { get; } = [];

    public override void OnStatus(StatusDto? status)
    {
        if (status is null)
        {
            // Служба недоступна: после возвращения журнал читается с начала и заменяет список. Ответ, запрошенный
            // до потери связи, к новому экземпляру службы не относится.
            _eventsGeneration++;
            _lastEventId = 0;
            _replaceEvents = true;
        }

        OnPropertyChanged(nameof(CanStartService));
        RefreshVerbose();
        var rows =(status?.Tunnels ?? []).Where(t => t.ServerNetworks is not null).Select(GatewaySessionRow.From).ToList();
        if (!rows.SequenceEqual(GatewaySessions))
        {
            GatewaySessions.Clear();
            foreach (var row in rows)
            {
                GatewaySessions.Add(row);
            }
        }

        if (Main.IsWindowVisible && Main.CurrentPage == this && status is not null && !IsBusy)
        {
            _ = LoadEventsQuietlyAsync();
        }
    }

    [RelayCommand]
    private Task StartServiceAsync() => RunAsync(async () =>
    {
        var (success, text) = await NetworkRecovery.StartServiceElevatedAsync();
        ShowMessage(text, isError: !success);
        await Main.RefreshAsync();
        return null;
    });

    /// <summary>Папка журналов службы; в проверках подменяется.</summary>
    internal string LogsFolder { get; set; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SplitVpn", "logs");

    /// <summary>
    /// Папку создаёт служба со своими правами доступа: интерфейс её не создаёт. Нет папки — проводник молча открыл бы
    /// другую, поэтому сообщаем, что журналов пока нет.
    /// </summary>
    [RelayCommand]
    private void OpenLogs()
    {
        var folder = LogsFolder;
        if (!LogsFolderMayExist(folder))
        {
            ShowMessage($"Журналов службы пока нет: папка {folder} появится после первого запуска службы.", isError: false);
            return;
        }

        TryOpenInShell(new ProcessStartInfo("explorer.exe", $"\"{folder}\"") { UseShellExecute = true },
            $"Папку журналов не удалось открыть. Откройте её в проводнике вручную: {folder}");
    }

    /// <summary>
    /// Папки точно нет — false. Directory.Exists не подходит: папка службы доступна администраторам, и закрытая
    /// выглядела бы отсутствующей; закрытую открывает проводник (он и запросит права).
    /// </summary>
    private static bool LogsFolderMayExist(string folder)
    {
        try
        {
            return File.GetAttributes(folder).HasFlag(FileAttributes.Directory);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}

/// <summary>Срок подробного журнала в списке выбора.</summary>
public sealed record VerboseDuration(string Title, int Minutes)
{
    public override string ToString() => Title;
}

/// <summary>
/// О программе: версия, источники данных и обновление. Проверку и загрузку ведёт служба, интерфейс
/// показывает её состояние и запускает установку с правами администратора.
/// </summary>
public sealed partial class AboutViewModel(MainViewModel main) : PageViewModel(main, "О программе", SymbolRegular.Info24)
{
    public string Version { get; } = typeof(AboutViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.1.0";

    public string CheckTargets { get; private set; } = "";

    /// <summary>Версия установленной службы: расхождение с интерфейсом означает незавершённое обновление.</summary>
    [ObservableProperty]
    private string? _versionMismatch;

    [ObservableProperty]
    private string _updateText = "Состояние обновления пока неизвестно.";

    [ObservableProperty]
    private string? _updateNotes;

    [ObservableProperty]
    private bool _canCheck;

    [ObservableProperty]
    private bool _canDownload;

    [ObservableProperty]
    private bool _canInstall;

    [ObservableProperty]
    private bool _canSkip;

    [ObservableProperty]
    private bool _showProgress;

    [ObservableProperty]
    private int _downloadPercent;

    [ObservableProperty]
    private bool _hasNotes;

    [ObservableProperty]
    private bool _hasNotesUrl;

    [ObservableProperty]
    private bool _hasInstallLog;

    private string? _availableVersion;
    private string? _notesUrl;
    private string? _installLogPath;

    public override async Task OnOpenedAsync()
    {
        try
        {
            var s = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            CheckTargets = $"Проверка подключения: иностранная цель {s.CheckTargets.Foreign}, российская {s.CheckTargets.Russian}.";
            OnPropertyChanged(nameof(CheckTargets));
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            CheckTargets = "";
            OnPropertyChanged(nameof(CheckTargets));
        }

        // Версия службы читается из реестра без прав администратора; обновляется при открытии страницы.
        var service = WindowsServiceHost.Version();
        VersionMismatch = service is not null && !string.Equals(service, Version, StringComparison.Ordinal)
            ? $"Версия службы — {service}. Перезапустите «Раздельный VPN», если обновление уже установлено."
            : null;
    }

    public override void OnStatus(StatusDto? status)
    {
        if (status?.Update is not { } update)
        {
            UpdateText = "Служба недоступна: состояние обновления неизвестно.";
            CanCheck = false;
            CanDownload = false;
            CanInstall = false;
            CanSkip = false;
            ShowProgress = false;
            DownloadPercent = 0;
            // Сведения прежнего ответа службы нельзя выдавать за актуальные.
            _availableVersion = null;
            _notesUrl = null;
            _installLogPath = null;
            UpdateNotes = null;
            HasNotes = false;
            HasNotesUrl = false;
            HasInstallLog = false;
            return;
        }

        _availableVersion = update.AvailableVersion;
        _notesUrl = HttpsUrl(update.NotesUrl);
        _installLogPath = update.InstallLogPath;
        UpdateNotes = update.Notes;
        HasNotes = !string.IsNullOrWhiteSpace(update.Notes);
        HasNotesUrl = _notesUrl is not null;
        HasInstallLog = !string.IsNullOrEmpty(update.InstallLogPath);
        ShowProgress = update.Phase == UpdatePhase.Downloading && update.PackageSize > 0;
        DownloadPercent = update.PackageSize > 0 ? (int)Math.Clamp(update.DownloadedBytes * 100 / update.PackageSize, 0, 100) : 0;
        CanCheck = update.Phase is not (UpdatePhase.Downloading or UpdatePhase.Installing);
        CanDownload = update.Phase == UpdatePhase.Available;
        CanInstall = update.Phase is UpdatePhase.Ready or UpdatePhase.Failed && _availableVersion is not null;
        CanSkip = update.Phase is UpdatePhase.Available or UpdatePhase.Ready && _availableVersion is not null;
        UpdateText = Describe(update);
    }

    private static string Describe(UpdateStatusDto update) => update.Phase switch
    {
        UpdatePhase.Available => $"Доступна версия {update.AvailableVersion} ({Format.Bytes(update.PackageSize)}); установщик ещё не скачан.",
        UpdatePhase.Downloading => $"Загружается версия {update.AvailableVersion}: {Format.Bytes(update.DownloadedBytes)} из {Format.Bytes(update.PackageSize)}.",
        UpdatePhase.Ready => $"Версия {update.AvailableVersion} готова к установке. Интерфейс закроется на время установки — после неё откройте программу из меню «Пуск»; возможно, понадобится снова войти в VPN.",
        UpdatePhase.Installing => "Обновление устанавливается.",
        UpdatePhase.Failed => update.LastInstallResult ?? "Последнее обновление не установилось.",
        _ when update.LastCheckUtc is null => "Проверок ещё не было.",
        _ => "Установлена последняя версия."
            + (update.SkippedVersion is { } skipped ? $" Версия {skipped} пропущена." : "")
            + (update.LastCheckUtc is { } moment ? $" Проверено: {Format.Local(moment)}." : " Проверок ещё не было."),
    };

    [RelayCommand]
    private Task CheckUpdateAsync() => RunAsync(async () =>
    {
        await Service.CommandAsync(new CheckUpdateRequest());
        await Main.RefreshAsync();
        return null;
    });

    [RelayCommand]
    private Task DownloadUpdateAsync() => RunAsync(async () =>
    {
        if (_availableVersion is not { } version)
        {
            return null;
        }

        await Service.CommandAsync(new DownloadUpdateRequest(version));
        await Main.RefreshAsync();
        return "Загрузка началась: ход виден здесь же.";
    });

    /// <summary>
    /// Установка: служба отдаёт проверенную команду, интерфейс запускает её с повышением прав и
    /// закрывается — иначе установщик не сможет заменить его файлы.
    /// </summary>
    [RelayCommand]
    private Task InstallUpdateAsync() => RunAsync(async () =>
    {
        if (_availableVersion is not { } version)
        {
            return null;
        }

        // Установка закрывает приложение: несохранённые черновики и правки страниц молча не теряются.
        if (!await Main.ConfirmDiscardUnsavedAsync(forUpdate: true))
        {
            return null;
        }

        if (!await Main.Confirm($"Установить обновление {version}?", ConfirmText(), "Установить"))
        {
            return null;
        }

        var install = await Service.RequestAsync<UpdateInstallDto>(new InstallUpdateRequest(version));
        var (processId, error) = LaunchInstaller(install);

        // Служба должна узнать номер процесса установщика или отказ в UAC: иначе она останется в состоянии установки.
        // Запущенный установщик сообщается один раз и коротко: интерфейс всё равно закрывается, а служба сама
        // разберётся по версии. Отказ — с повторами: без него служба до 5 минут отклоняет повторную установку.
        var reported = await ReportInstallStartedAsync(Service, processId, install.AttemptId,
            error is null ? 1 : RefusalReportAttempts, error is null ? TimeSpan.FromSeconds(3) : ReportTimeout, ReportPause);
        if (error is not null)
        {
            // Причина отказа видна в любом случае; недоставленный отчёт — лишь подсказка, когда можно повторить.
            ShowMessage(reported ? error : error + " " + RefusalNotReportedText, isError: true);
            try
            {
                await Main.RefreshAsync();
            }
            catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException or OperationCanceledException)
            {
                SplitVpn.Core.Diagnostics.Verbose.Write("Update", "состояние после отказа установки не обновлено: " + ex.Message);
            }

            return null;
        }

        ShowMessage("Обновление устанавливается. Интерфейс закроется — после установки откройте «Раздельный VPN» из меню «Пуск»; возможно, понадобится снова войти в VPN.", isError: false);
        await Task.Delay(TimeSpan.FromSeconds(2));
        if (Application.Current is App application)
        {
            await application.ExitApplicationAsync();
        }

        return null;
    });

    /// <summary>Запуск установщика с повышением прав; в проверках подменяется.</summary>
    internal Func<UpdateInstallDto, (int ProcessId, string? Error)> LaunchInstaller { get; set; } = UpdateLauncher.Start;

    /// <summary>Сколько раз сообщать службе об отказе запуска установщика, сколько ждать ответа и паузу между попытками.</summary>
    internal const int RefusalReportAttempts = 3;

    internal TimeSpan ReportTimeout { get; set; } = TimeSpan.FromSeconds(5);

    internal TimeSpan ReportPause { get; set; } = TimeSpan.FromSeconds(1);

    internal const string RefusalNotReportedText = "Служба не получила сообщение об отмене: повторная установка станет доступна в течение 5 минут.";

    /// <summary>
    /// Сообщить службе номер процесса установщика (ноль — запуск не состоялся) с конечным сроком на каждую попытку.
    /// Повтор безопасен: служба принимает отчёт только для своей попытки (AttemptId) и только один раз.
    /// </summary>
    /// <returns>false — служба так и не подтвердила отчёт.</returns>
    internal static async Task<bool> ReportInstallStartedAsync(ServiceConnection service, int processId, Guid? attemptId,
        int attempts, TimeSpan timeout, TimeSpan pause)
    {
        ArgumentNullException.ThrowIfNull(service);
        for (var attempt = 1; ; attempt++)
        {
            using var deadline = new CancellationTokenSource(timeout);
            try
            {
                await service.CommandAsync(new UpdateStartedRequest(processId) { AttemptId = attemptId }, deadline.Token);
                return true;
            }
            catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException or OperationCanceledException)
            {
                SplitVpn.Core.Diagnostics.Verbose.Write("Update", (processId > 0 ? "установщик запущен" : "установщик не запущен")
                    + $"; служба не подтвердила отчёт (попытка {attempt} из {attempts}): " + ex.Message);
                if (attempt >= attempts)
                {
                    return false;
                }
            }

            await Task.Delay(pause);
        }
    }

    private static string ConfirmText() => "При обновлении служба перезапустится. SSH-туннели закроются на время перезапуска. Для Cisco AnyConnect может потребоваться повторный вход. Разрешение имён временно прервётся. Интерфейс закроется и сам не откроется: после установки откройте «Раздельный VPN» из меню «Пуск».";

    [RelayCommand]
    private Task SkipUpdateAsync() => RunAsync(async () =>
    {
        if (_availableVersion is not { } version)
        {
            return null;
        }

        await Service.CommandAsync(new SkipUpdateRequest(version));
        await Main.RefreshAsync();
        return $"Версия {version} больше не будет предлагаться.";
    });

    [RelayCommand]
    private void OpenNotes()
    {
        if (HttpsUrl(_notesUrl) is { } url)
        {
            TryOpenInShell(new ProcessStartInfo(url) { UseShellExecute = true },
                $"Заметки к выпуску не открылись: браузер по умолчанию не запустился. Адрес заметок: {url}");
        }
    }

    /// <summary>
    /// Адрес заметок приходит из манифеста обновления и открывается оболочкой: допускается только абсолютный
    /// адрес HTTPS, иначе оболочка открыла бы файл или запустила программу.
    /// </summary>
    private static string? HttpsUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps ? uri.AbsoluteUri : null;

    /// <summary>Журнал установки лежит в данных службы: проводник запросит права администратора.</summary>
    [RelayCommand]
    private void OpenInstallLog()
    {
        if (_installLogPath is { } path)
        {
            TryOpenInShell(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true },
                $"Журнал установки не открылся. Он лежит здесь: {path}");
        }
    }
}

/// <summary>
/// Строка диагностики о сеансе шлюза AnyConnect. Технические подробности (протокол канала, MTU, версия библиотеки)
/// вынесены в подсказку <see cref="Details"/>: в основной строке — то, что понятно без знания сетей.
/// </summary>
public sealed record GatewaySessionRow(string Title, string Description, string? Details = null)
{
    public override string ToString() => $"{Title}: {Description}";

    public static GatewaySessionRow From(TunnelStatusDto tunnel)
    {
        var n = tunnel.ServerNetworks!;
        var parts = new List<string>
        {
            n.DtlsActive ? "быстрый канал (UDP)" : "обычный канал (TCP)",
            Format.Count(n.TotalNetworks, "сеть", "сети", "сетей"),
        };
        var details = new List<string>
        {
            n.DtlsActive ? "Канал DTLS (UDP)" : "Канал TLS (TCP): UDP недоступен или выключен",
            "MTU " + n.Mtu.ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
        if (n.Dns.Count > 0)
        {
            parts.Add("DNS " + string.Join(", ", n.Dns));
        }

        if (n.DnsSuffixes.Count > 0)
        {
            parts.Add("суффиксы " + string.Join(", ", n.DnsSuffixes));
        }

        if (n.SessionExpiresUtc is { } expires)
        {
            parts.Add("сеанс до " + Format.Local(expires));
        }

        if (n.ProxyPac is { } pac)
        {
            parts.Add((n.ApplyProxy ? "прокси применяется: " : "прокси шлюза не применяется: ") + pac);
        }

        if (n.ClientVersion is { } version)
        {
            details.Add("libopenconnect " + version);
        }

        return new GatewaySessionRow(tunnel.Name + (tunnel.VpnAddress is { } address ? " · " + address : ""), string.Join(" · ", parts), string.Join(" · ", details));
    }
}
