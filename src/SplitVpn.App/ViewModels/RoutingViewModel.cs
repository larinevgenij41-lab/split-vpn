using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using SplitVpn.Core.Geo;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using Wpf.Ui.Controls;

namespace SplitVpn.App.ViewModels;

/// <summary>
/// Доска маршрутизации: колонки — куда идёт трафик (напрямую, в туннель, в группу туннелей, в блок),
/// карточки — что именно идёт (RU-база, остальной интернет, сети, домены). Карточки переносятся мышью
/// или через меню «Переместить в…».
/// </summary>
public sealed partial class RoutingViewModel : PageViewModel
{
    private readonly List<BoardCard> _cards = [];
    private readonly List<BoardFolder> _folders = [];
    private AppSettings _settings = new();

    public RoutingViewModel(MainViewModel main)
        : base(main, "Маршрутизация", SymbolRegular.Globe24)
    {
    }

    public ObservableCollection<BoardColumn> Columns { get; } = [];

    public ObservableCollection<GroupItem> Groups { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowBoard))]
    [NotifyPropertyChangedFor(nameof(IsSearching))]
    private string _search = "";

    public bool IsSearching => !ShowBoard;

    public bool ShowBoard => string.IsNullOrWhiteSpace(Search);

    /// <summary>
    /// Сколько найденных карточек показывается сразу. У каждой полный шаблон (меню, список приоритета), и запрос
    /// вроде «.ru» по сотням правил строил бы тысячи карточек: окно замирало.
    /// </summary>
    public const int SearchLimit = 200;

    /// <summary>
    /// Найденное. Коллекция одна на всё время жизни страницы и обновляется на месте: правка из результатов
    /// (перенос, приоритет) не пересоздаёт строки, и фокус клавиатуры остаётся на месте.
    /// </summary>
    public ObservableCollection<RouteSearchResult> SearchResults { get; } = [];

    /// <summary>Совпадений больше <see cref="SearchLimit"/>: показаны первые, запрос стоит уточнить.</summary>
    [ObservableProperty]
    private bool _searchHasMore;

    public static string SearchLimitText => $"Показаны первые {SearchLimit} — уточните запрос";

    partial void OnSearchChanged(string value) => RefreshSearch();

    /// <summary>Совпадения в порядке доски: колонка, её карточки, правила в папках.</summary>
    private IEnumerable<(object Key, BoardEntry? Entry, string Location)> FindMatches(string query)
    {
        foreach (var column in Columns)
        {
            var matchesColumn = column.Title.Contains(query, StringComparison.OrdinalIgnoreCase);
            if (matchesColumn && column.Cards.Count == 0) { yield return (column, null, column.Title); }
            foreach (var entry in column.Cards)
            {
                if (matchesColumn || entry.Title.Contains(query, StringComparison.OrdinalIgnoreCase))
                {
                    yield return (entry, entry, column.Title);
                }
                else if (entry is BoardFolder folder)
                {
                    foreach (var card in folder.Cards.Where(c => c.Title.Contains(query, StringComparison.OrdinalIgnoreCase)))
                    {
                        yield return (card, card, $"{column.Title} / {folder.Name}");
                    }
                }
            }
        }
    }

    /// <summary>
    /// Сверяет коллекцию результатов с доской: оставшиеся строки сохраняются (у перенесённой меняется только
    /// подпись), пропавшие убираются, новые вставляются на свои места.
    /// </summary>
    private void RefreshSearch()
    {
        if (ShowBoard)
        {
            SearchResults.Clear();
            SearchHasMore = false;
            return;
        }

        var found = FindMatches(Search.Trim()).Take(SearchLimit + 1).ToList();
        SearchHasMore = found.Count > SearchLimit;
        if (SearchHasMore)
        {
            found.RemoveAt(SearchLimit);
        }

        var existing = SearchResults.ToDictionary(r => r.Key);
        var wanted = new List<RouteSearchResult>(found.Count);
        foreach (var (key, entry, location) in found)
        {
            if (existing.TryGetValue(key, out var result))
            {
                result.Location = location;
            }
            else
            {
                result = new RouteSearchResult(key, entry, location);
            }

            wanted.Add(result);
        }

        var keep = wanted.ToHashSet();
        for (var i = SearchResults.Count - 1; i >= 0; i--)
        {
            if (!keep.Contains(SearchResults[i]))
            {
                SearchResults.RemoveAt(i);
            }
        }

        for (var i = 0; i < wanted.Count; i++)
        {
            if (i < SearchResults.Count && ReferenceEquals(SearchResults[i], wanted[i]))
            {
                continue;
            }

            var at = SearchResults.IndexOf(wanted[i]);
            if (at >= 0)
            {
                SearchResults.Move(at, i);
            }
            else
            {
                SearchResults.Insert(i, wanted[i]);
            }
        }
    }

    internal void MarkPriorityChanged()
    {
        NoteEdit();
        SetProperty(ref _dirty, true, nameof(Dirty));
    }

    private bool _dirty;

    /// <summary>Доска хоть раз загружена из службы: до этого правки не на чем основывать.</summary>
    private bool _loaded;

    /// <summary>Идёт сохранение доски: перечитывать её нельзя, служба может ответить ещё прежними настройками.</summary>
    private int _saving;

    /// <summary>Идёт загрузка доски: сохранять нельзя, загрузка перерисует доску после сохранения.</summary>
    private int _loading;

    /// <summary>
    /// Растёт при начале и конце каждого сохранения. Ответ загрузки, начатой до конца сохранения, отбрасывается:
    /// после сохранения доска остаётся ровно той, что сохранена.
    /// </summary>
    private int _saveGeneration;

    private bool CanSave => _loading == 0;

    private bool CanReload => _saving == 0;

    /// <summary>
    /// Кнопка «Отменить изменения» доступна при правках и, без них, пока доска ни разу не загружена: если при открытии
    /// служба не отвечала, это единственный способ перечитать доску вручную.
    /// </summary>
    public bool CanReloadBoard => Dirty || !_loaded;

    /// <summary>Хотя бы одна загрузка доски уже начиналась (страницу открывали).</summary>
    private bool _loadAttempted;

    /// <summary>Последнее обновление состояния — без службы (или ещё не приходило).</summary>
    private bool _serviceWasMissing = true;

    protected override void OnPropertyChanged(System.ComponentModel.PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName == nameof(Dirty))
        {
            OnPropertyChanged(nameof(CanReloadBoard));
        }
    }

    private void RefreshBoardCommands()
    {
        SaveCommand.NotifyCanExecuteChanged();
        ReloadCommand.NotifyCanExecuteChanged();
    }

    /// <summary>Есть несохранённые правки доски. Каждая отметка правки увеличивает счётчик правок страницы.</summary>
    public bool Dirty
    {
        get => _dirty;
        set
        {
            if (value)
            {
                NoteEdit();
            }
            PreviewText = null;

            SetProperty(ref _dirty, value);
            // Правка могла перенести, добавить или убрать найденное: строки сверяются на месте, а не строятся заново.
            if (!ShowBoard)
            {
                RefreshSearch();
            }
        }
    }

    [ObservableProperty]
    private string _geoSummary = "—";

    [ObservableProperty]
    private string _geoChecks = "—";

    [ObservableProperty]
    private string? _geoPending;

    private string? _geoPendingRevision;
    private string? _bypassPendingRevision;

    [ObservableProperty]
    private int _geoSkipped;

    [ObservableProperty]
    private string _bypassSummary = "—";

    [ObservableProperty]
    private string _bypassChecks = "—";

    [ObservableProperty]
    private string? _bypassPending;

    [ObservableProperty]
    private int _bypassSkipped;

    /// <summary>Несохранённая доска при возврате на страницу не перечитывается: правки не теряются.</summary>
    /// <summary>Доска, не загруженная ни разу (служба не отвечала), догружается при каждом открытии, даже с правками.</summary>
    public override Task OnOpenedAsync() => Dirty && _loaded ? Task.CompletedTask : RunAsync(LoadAsync);

    public override void OnStatus(StatusDto? status)
    {
        var live = status?.Tunnels.ToDictionary(t => t.ProfileId);
        foreach (var column in Columns)
        {
            if (column.Target.IsTunnel(out var id) && (live is null || !live.ContainsKey(id)))
            {
                column.Tone = Views.StateTone.Neutral;
                column.Subtitle = "Состояние неизвестно";
            }
        }

        var becameAvailable = status is not null && _serviceWasMissing;
        _serviceWasMissing = status is null;
        if (status is null)
        {
            return;
        }

        // Доску открывали, когда служба не отвечала: она пустая и без загрузки не сохраняется. Служба появилась —
        // доска догружается сама. Несохранённые правки не трогаются: перечитать их можно только осознанно.
        if (becameAvailable && _loadAttempted && !_loaded && !Dirty && _loading == 0 && _saving == 0)
        {
            _ = RunAsync(LoadAsync);
        }

        GeoSummary = status.GeoRevision is null
            ? "База не загружена — российские адреса идут туда же, куда остальной интернет."
            : $"IPv4: {Format.Number(status.GeoV4Count)} сетей, IPv6: {Format.Number(status.GeoV6Count)} (IPv6 пока ограничен). Загружена {Format.Local(status.GeoDownloadedUtc)}, версия {status.GeoRevision[..Math.Min(12, status.GeoRevision.Length)]}.";
        GeoChecks = $"Последняя проверка: {Format.Local(status.GeoLastCheckUtc)} — {status.GeoLastResult ?? "нет данных"}. Следующая: {Format.Local(status.GeoNextCheckUtc)}.";
        _geoPendingRevision = status.GeoPendingRevision;
        GeoPending = _geoPendingRevision is null ? null : $"Новая база ждёт подтверждения: {status.GeoPendingReason}";
        GeoSkipped = status.GeoSkippedCount;
        SyncBypass(status.Bypass);
        foreach (var card in _cards.Where(c => c.Kind == CardKind.ServerNetworks))
        {
            card.Subtitle = GatewaySummary(status.Tunnels.FirstOrDefault(t => t.ProfileId == card.ProfileId)?.ServerNetworks);
        }

        foreach (var tunnel in status.Tunnels)
        {
            if (Columns.FirstOrDefault(c => c.Target.IsTunnel(out var id) && id == tunnel.ProfileId) is { } column)
            {
                column.Subtitle = StatusText.StateName(tunnel.State) + (tunnel.VpnAddress is null ? "" : ", адрес " + tunnel.VpnAddress);
                column.Tone = tunnel.State == ConnectionState.Connected ? Views.StateTone.Success
                    : tunnel.State is ConnectionState.Error or ConnectionState.TrafficBlocked ? Views.StateTone.Critical
                    : Views.StateTone.Caution;
            }
        }
    }

    /// <summary>
    /// Загружает доску из службы. Если, пока шёл запрос, пользователь изменил уже загруженную доску, ответ
    /// не применяется: правки не теряются, отметка несохранённых правок остаётся. Возвращает, применён ли ответ.
    /// </summary>
    private async Task<bool> LoadAsync()
    {
        var edits = EditGeneration;
        var saves = _saveGeneration;
        AppSettings settings;
        _loadAttempted = true;
        _loading++;
        RefreshBoardCommands();
        try
        {
            settings = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        }
        finally
        {
            _loading--;
            RefreshBoardCommands();
        }

        if (saves != _saveGeneration || _saving > 0)
        {
            // Служба могла ответить ещё прежними настройками: такой ответ вернул бы доску к виду до сохранения,
            // и следующее «Сохранить» молча записало бы его поверх.
            // Кнопка «Отменить изменения» без правок недоступна: после удачного сохранения на доске и так сохранённый вид.
            ShowMessage("Доска не перечитана: одновременно шло сохранение. Чтобы загрузить сохранённый вид, откройте страницу заново"
                + " (если остались несохранённые правки — нажмите «Отменить изменения»).", isError: false);
            return false;
        }

        if (edits != EditGeneration)
        {
            ShowMessage("Доска не перечитана: пока шла загрузка, вы её изменили. «Отменить изменения» загрузит сохранённый вид.", isError: false);
            return false;
        }

        _settings = settings;
        _loaded = true;
        PopulateBoard(settings);
        return true;
    }

    private void PopulateBoard(AppSettings settings)
    {
        NetworkProfiles.Clear();
        foreach (var route in settings.NetworkRoutes) { NetworkProfiles.Add(route); }
        OnPropertyChanged(nameof(CanReloadBoard));
        AddGroupCommand.NotifyCanExecuteChanged();
        _folders.Clear();
        foreach (var folder in settings.RoutingFolders)
        {
            _folders.Add(new BoardFolder(this, folder.Id, folder.Name, folder.Target) { Priority = folder.Priority });
        }

        _cards.Clear();
        _cards.Add(new BoardCard(this, CardKind.Default, "Остальной интернет", "Всё, что не попало в другие карточки", settings.DefaultTarget));
        _cards.Add(new BoardCard(this, CardKind.Geo, "Россия (RU-база)", "Адреса из автообновляемой базы", settings.GeoTarget));
        // Список обхода блокировок перекрывает RU-базу: заблокированный ресурс на российском адресе
        // пойдёт туда, куда указывает эта карточка, а не «напрямую».
        _cards.Add(new BoardCard(this, CardKind.Bypass, "Обход блокировок",
            "Адреса заблокированных ресурсов; важнее RU-базы", settings.BypassTarget ?? settings.DefaultTarget));
        foreach (var rule in settings.Rules)
        {
            _cards.Add(new BoardCard(this, CardKind.Network, rule.Cidr, rule.Comment, rule.Target) { FolderId = rule.FolderId, Priority = rule.Priority });
        }

        foreach (var rule in settings.DomainRules)
        {
            _cards.Add(new BoardCard(this, CardKind.Domain, rule.Suffix, rule.Comment, rule.Target) { FolderId = rule.FolderId, Priority = rule.Priority });
        }

        _cards.AddRange(settings.Profiles.Where(p => p is { Protocol: VpnProtocol.AnyConnect } && p.Role != ProfileRole.Off).Select(GatewayCard));

        Groups.Clear();
        foreach (var group in settings.Groups)
        {
            Groups.Add(GroupItem.From(group, settings.Profiles, MarkDirty));
        }

        // Сброс до пересборки: пересборка сама отмечает правки, когда возвращает карточку без цели в «Напрямую»
        // или убирает пропавшую папку. Такую поправку нужно сохранить, иначе служба продолжит работать по старой.
        Dirty = false;
        RebuildColumns();
        if (Dirty)
        {
            ShowMessage("Часть карточек вела в выключенное подключение или удалённую группу и перенесена в «Напрямую». Сохраните доску.", isError: false);
        }

    }

    /// <summary>Карточка сетей, которые назначает шлюз AnyConnect.</summary>
    private BoardCard GatewayCard(ConnectionProfile profile)
    {
        var status = Main.Status?.Tunnels.FirstOrDefault(t => t.ProfileId == profile.Id)?.ServerNetworks;
        return new BoardCard(this, CardKind.ServerNetworks, $"Сети шлюза «{profile.Name}»", GatewaySummary(status),
            AppSettings.ServerNetworksTarget(profile), profile.AnyConnect.UserRulesOverrideServerNetworks)
        {
            ProfileId = profile.Id,
        };
    }

    /// <summary>Пересобирает колонки: напрямую, по одной на подключение и группу, блокировать.</summary>
    private void RebuildColumns()
    {
        var drafts = Columns.ToDictionary(c => c.Target, c => c.NewValue);
        var foldersById = _folders.ToDictionary(f => f.Id);
        var columns = new List<BoardColumn>
        {
            new(this, RouteTarget.Direct, "Напрямую", "Через основной адаптер, без VPN", Views.StateTone.Success),
        };
        columns.AddRange(_settings.Profiles
            .Where(p => p.Role != ProfileRole.Off)
            .Select(p => new BoardColumn(this, RouteTarget.Tunnel(p.Id), p.Name, p.Protocol == VpnProtocol.AnyConnect ? "Cisco AnyConnect" : RoleText(p.Role), Views.StateTone.Accent)
            {
                IsAnyConnect = p.Protocol == VpnProtocol.AnyConnect,
            }));
        columns.AddRange(Groups.Select(g => new BoardColumn(this, RouteTarget.Group(g.Id), g.Name, g.Summary, Views.StateTone.Accent)));
        columns.Add(new BoardColumn(this, RouteTarget.Blocked, "Блокировать", "Трафик не выпускается никуда", Views.StateTone.Critical));

        foreach (var folder in _folders)
        {
            folder.Cards.Clear();
            if (columns.All(c => c.Target != folder.Target))
            {
                folder.Target = RouteTarget.Direct;
                Dirty = true;
            }
        }

        foreach (var card in _cards)
        {
            if (card.FolderId is { } folderId && foldersById.TryGetValue(folderId, out var folder))
            {
                card.Target = folder.Target;
                folder.Cards.Add(card);
                continue;
            }

            if (card.FolderId is not null)
            {
                // Папка могла быть удалена из файла вручную: правило остаётся отдельной карточкой.
                card.FolderId = null;
                Dirty = true;
            }

            var column = columns.Find(c => c.Target == card.Target);
            if (column is null)
            {
                // Цель исчезла (подключение выключили или группу удалили) — карточка возвращается в «Напрямую».
                column = columns[0];
                card.Target = column.Target;
                Dirty = true;
            }

            column.Cards.Add(card);
        }

        foreach (var folder in _folders)
        {
            columns.Find(c => c.Target == folder.Target)!.Cards.Add(folder);
        }

        Columns.Clear();
        foreach (var column in columns)
        {
            if (drafts.TryGetValue(column.Target, out var draft)) { column.NewValue = draft; }
            Columns.Add(column);
        }

        RefreshSearch();
        RefreshMoveMenus();
    }

    /// <summary>Меню "Переместить в..." и "В папку..." считаются из текущих колонок и папок: после их смены сообщаем об этом.</summary>
    internal void RefreshMoveMenus()
    {
        foreach (var card in _cards)
        {
            card.RaiseTargetsChanged();
        }

        foreach (var folder in _folders)
        {
            folder.RaiseTargetsChanged();
        }
    }

    private static string RoleText(ProfileRole role) => role == ProfileRole.Primary ? "Опорное подключение" : "Дополнительное подключение";

    private static string GatewaySummary(ServerNetworksDto? networks) => networks is null
        ? "Шлюз назначит сети при входе"
        : Format.Count(networks.TotalNetworks, "сеть", "сети", "сетей") + (networks.Dns.Count > 0 ? ", DNS " + string.Join(", ", networks.Dns) : "");

    /// <summary>
    /// Куда нельзя перенести карточку: «Остальной интернет» и RU-базу — в AnyConnect (он поднимается только после
    /// входа пользователя), сети шлюза — в группу. null — можно.
    /// </summary>
    internal static string? MoveRestriction(BoardCard card, BoardColumn target) => (card.Kind, target) switch
    {
        (CardKind.Default or CardKind.Geo or CardKind.Bypass, { IsAnyConnect: true }) => $"«{card.Title}» нельзя направить в AnyConnect: его сеанс поднимается только после входа пользователя.",
        (CardKind.ServerNetworks, _) when target.Target.Kind == TargetKind.Group => "Сети шлюза нельзя направить в группу подключений.",
        _ => null,
    };

    /// <summary>Правка группы: доска помечается изменённой, а колонка группы сразу показывает новое название и состав.</summary>
    internal void MarkDirty()
    {
        Dirty = true;
        foreach (var group in Groups)
        {
            if (Columns.FirstOrDefault(c => c.Target == RouteTarget.Group(group.Id)) is { } column)
            {
                column.Title = group.Name;
                column.Subtitle = group.Summary;
            }
        }
    }

    internal static bool CanMove(BoardEntry entry, BoardColumn target) => entry is not BoardCard card || MoveRestriction(card, target) is null;

    /// <summary>Переносит карточку или всю папку в другую колонку.</summary>
    internal void Move(BoardEntry entry, BoardColumn target)
    {
        if (entry is BoardFolder folder)
        {
            var source = Columns.FirstOrDefault(c => c.Cards.Contains(folder));
            if (source is null || source == target)
            {
                return;
            }

            source.Cards.Remove(folder);
            folder.Target = target.Target;
            foreach (var folderCard in folder.Cards)
            {
                folderCard.Target = target.Target;
            }

            folder.FocusOnLoad = true;
            target.Cards.Add(folder);
            Dirty = true;
            Message = null;
            return;
        }

        if (entry is not BoardCard card)
        {
            return;
        }

        var parent = FolderOf(card);
        var sourceColumn = parent is null
            ? Columns.FirstOrDefault(c => c.Cards.Contains(card))
            : Columns.FirstOrDefault(c => c.Cards.Contains(parent));
        if (sourceColumn is null || parent is null && sourceColumn == target)
        {
            return;
        }

        if (MoveRestriction(card, target) is { } restriction)
        {
            ShowMessage(restriction, isError: true);
            return;
        }

        if (parent is null)
        {
            sourceColumn.Cards.Remove(card);
        }
        else
        {
            // Перенос отдельного правила всегда вынимает его из прежней папки.
            parent.Cards.Remove(card);
            card.FolderId = null;
        }

        card.Target = target.Target;
        card.FocusOnLoad = true;
        target.Cards.Add(card);
        Dirty = true;
        Message = null;
        RefreshMoveMenus();
    }

    internal void MoveToFolder(BoardCard card, BoardFolder destination)
    {
        if (card.FolderId == destination.Id || card.Kind is not (CardKind.Network or CardKind.Domain))
        {
            return;
        }

        var parent = FolderOf(card);
        var source = parent is null
            ? Columns.FirstOrDefault(c => c.Cards.Contains(card))
            : Columns.FirstOrDefault(c => c.Cards.Contains(parent));
        if (source is null)
        {
            return;
        }

        if (parent is null)
        {
            source.Cards.Remove(card);
        }
        else
        {
            parent.Cards.Remove(card);
        }

        card.FolderId = destination.Id;
        card.Target = destination.Target;
        destination.Cards.Add(card);
        destination.IsExpanded = true;
        Dirty = true;
        Message = null;
        RefreshMoveMenus();
    }

    internal void Extract(BoardCard card)
    {
        if (FolderOf(card) is not { } parent)
        {
            return;
        }

        var column = Columns.FirstOrDefault(c => c.Cards.Contains(parent));
        if (column is null)
        {
            return;
        }

        parent.Cards.Remove(card);
        card.FolderId = null;
        card.Target = parent.Target;
        column.Cards.Insert(Math.Min(column.Cards.IndexOf(parent) + 1, column.Cards.Count), card);
        Dirty = true;
        RefreshMoveMenus();
    }

    internal void Remove(BoardCard card)
    {
        FolderOf(card)?.Cards.Remove(card);
        foreach (var column in Columns)
        {
            column.Cards.Remove(card);
        }

        _cards.Remove(card);
        Dirty = true;
    }

    internal BoardFolder CreateFolder(BoardColumn column)
    {
        var folder = new BoardFolder(this, Guid.NewGuid(), UniqueFolderName("Новая папка"), column.Target) { IsExpanded = true };
        _folders.Add(folder);
        column.Cards.Add(folder);
        Dirty = true;
        Message = null;
        RefreshMoveMenus();
        return folder;
    }

    internal void RemoveFolder(BoardFolder folder)
    {
        var column = Columns.FirstOrDefault(c => c.Cards.Contains(folder));
        if (column is null)
        {
            return;
        }

        var index = column.Cards.IndexOf(folder);
        var cards = folder.Cards.ToList();
        folder.Cards.Clear();
        column.Cards.Remove(folder);
        _folders.Remove(folder);
        foreach (var card in cards)
        {
            // «Удалить папку» означает только распустить её: правила остаются в той же колонке.
            card.FolderId = null;
            column.Cards.Insert(index++, card);
        }

        Dirty = true;
        RefreshMoveMenus();
    }

    internal IReadOnlyList<BoardFolder> FolderTargetsFor(BoardCard card) => card.Kind is CardKind.Network or CardKind.Domain
        ? _folders.Where(f => f.Id != card.FolderId).ToList()
        : [];

    private BoardFolder? FolderOf(BoardCard card) => card.FolderId is { } id ? _folders.Find(f => f.Id == id) : null;

    private string UniqueFolderName(string name)
    {
        var candidate = name;
        for (var i = 2; _folders.Any(f => string.Equals(f.Name, candidate, StringComparison.OrdinalIgnoreCase)); i++)
        {
            candidate = $"{name} {i}";
        }

        return candidate;
    }

    /// <summary>
    /// Предел подсетей из одного диапазона: дальше доска превращается в стену карточек. Любой диапазон IPv4 покрывается
    /// не больше чем 62 подсетями, поэтому предел ниже: 16 хватает на обычные диапазоны вида «.1-.254» (14 подсетей).
    /// </summary>
    internal const int MaxRangeCidrs = 16;

    /// <summary>Диапазон или его ошибка: null — текст не похож на диапазон IPv4 «a.b.c.d-e.f.g.h».</summary>
    internal sealed record RangeParse(IReadOnlyList<Ipv4Cidr>? Cidrs, string? Error);

    /// <summary>
    /// «a.b.c.d-e.f.g.h» (пробелы вокруг «-» допустимы) — наименьший набор подсетей, покрывающий ровно этот диапазон.
    /// Ошибка — конец меньше начала или подсетей больше <see cref="MaxRangeCidrs"/>.
    /// </summary>
    internal static RangeParse? RangeInput(string value)
    {
        var dash = value.IndexOf('-', StringComparison.Ordinal);
        if (dash <= 0 || dash != value.LastIndexOf('-')
            || !Ipv4.TryParse(value[..dash], out var start) || !Ipv4.TryParse(value[(dash + 1)..], out var end))
        {
            return null;
        }

        if (end < start)
        {
            return new RangeParse(null, $"«{value}»: конец диапазона меньше начала. Укажите диапазон вида 10.0.0.1-10.0.0.9.");
        }

        var cidrs = CidrCover.Cover(new Ipv4Range(start, end));
        return cidrs.Count > MaxRangeCidrs
            ? new RangeParse(null, $"«{value}»: диапазон раскладывается на {cidrs.Count} подсетей — больше {MaxRangeCidrs}. Укажите его подсетями (CIDR) или разбейте на части.")
            : new RangeParse(cidrs, null);
    }

    private void AddRange(RouteTarget target, string value, RangeParse range, BoardColumn? column, BoardFolder? folder)
    {
        if (range.Error is { } error)
        {
            ShowMessage(error, isError: true);
            return;
        }

        var added = new List<string>();
        foreach (var network in range.Cidrs!)
        {
            if (_cards.Exists(c => c.Kind == CardKind.Network && Ipv4Cidr.TryParse(c.Title, out var existing) && existing == network))
            {
                continue;
            }

            AddCard(new BoardCard(this, CardKind.Network, network.ToString(), null, target), column, folder);
            added.Add(network.ToString());
        }

        ShowMessage(added.Count == 0
            ? $"Все подсети диапазона {value} уже есть на доске."
            : $"Диапазон {value} добавлен подсетями: {string.Join(", ", added)}.", isError: false);
    }

    /// <summary>Добавляет в колонку или папку сеть (если текст похож на CIDR), диапазон IPv4 или домен.</summary>
    internal void Add(BoardColumn column, string text) => Add(column.Target, text, column, null);

    internal void Add(BoardFolder folder, string text) => Add(folder.Target, text, null, folder);

    private void Add(RouteTarget target, string text, BoardColumn? column, BoardFolder? folder)
    {
        var input = (text ?? "").Trim();
        if (input.Length == 0)
        {
            return;
        }

        var value = BoardInput(input, out var ipv6);
        if (ipv6)
        {
            ShowMessage($"«{input}»: IPv6-адреса на доску не добавляются — публичный IPv6 блокируется, пока включена защита.", isError: true);
            return;
        }

        // Диапазон «10.0.0.1-10.0.0.9» — это сети, а не домен (Uri.CheckHostName принимает его за имя DNS):
        // он раскладывается на наименьший набор подсетей.
        if (RangeInput(value) is { } range)
        {
            AddRange(target, value, range, column, folder);
            return;
        }

        // «*.example.org» — привычная запись «домен со всеми поддоменами»: правило домена так и работает.
        if (value.StartsWith("*.", StringComparison.Ordinal))
        {
            value = value[2..];
        }

        // Сеть - только когда до «/» стоит адрес (цифры и точки): «example.org/» - это домен, а не сеть.
        var slash = value.IndexOf('/', StringComparison.Ordinal);
        var head = slash < 0 ? value : value[..slash];
        var kind = head.Length > 0 && head.All(c => char.IsAsciiDigit(c) || c == '.') ? CardKind.Network : CardKind.Domain;
        if (kind == CardKind.Network)
        {
            var cidr = value.Contains('/', StringComparison.Ordinal) ? value : value + "/32";
            var (_, errors) = SettingsSerializer.ParseRules([new UserRuleSetting { Cidr = cidr, Target = target }]);
            if (errors.Count > 0)
            {
                ShowMessage(string.Join(" ", errors), isError: true);
                return;
            }

            var network = Ipv4Cidr.Parse(cidr);
            cidr = network.ToString();
            if (_cards.Exists(c => c.Kind == CardKind.Network && Ipv4Cidr.TryParse(c.Title, out var existing) && existing == network))
            {
                ShowMessage($"Сеть {cidr} уже есть на доске.", isError: true);
                return;
            }

            AddCard(new BoardCard(this, CardKind.Network, cidr, null, target), column, folder);
            return;
        }

        // Те же проверки, что у службы при сохранении: иначе карточка ляжет на доску, а сохранится вся доска с ошибкой.
        var suffix = SettingsSerializer.NormalizeSuffix(value.TrimEnd('/'));
        if (!SettingsSerializer.IsValidSuffix(suffix))
        {
            ShowMessage($"«{value}»: неверный домен. Укажите имя вида example.org.", isError: true);
            return;
        }

        if (!SettingsSerializer.IsValidDomainSuffix(suffix))
        {
            ShowMessage($"«{value}»: правило нельзя задать для домена верхнего уровня целиком — под него попадёт вся зона «{suffix}». Укажите имя вида example.{suffix}.", isError: true);
            return;
        }

        if (_cards.Exists(c => c.Kind == CardKind.Domain && string.Equals(c.Title, suffix, StringComparison.OrdinalIgnoreCase)))
        {
            ShowMessage($"Домен «{suffix}» уже есть на доске.", isError: true);
            return;
        }

        AddCard(new BoardCard(this, CardKind.Domain, suffix, null, target), column, folder);
    }

    /// <summary>
    /// Приводит вставленный текст к адресу, сети или домену: из ссылки http/https берётся имя узла, у «узел:порт»
    /// отрезается порт. <paramref name="ipv6"/> — введён IPv6-адрес или сеть (в том числе в квадратных скобках).
    /// </summary>
    internal static string BoardInput(string value, out bool ipv6)
    {
        ipv6 = false;
        if (Uri.TryCreate(value, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
        {
            value = uri.Host;
        }

        if (value.StartsWith('[') && value.IndexOf(']', StringComparison.Ordinal) is var close and > 0)
        {
            // [2001:db8::1] или [2001:db8::1]:443.
            ipv6 = IsIpv6(value[1..close]);
            return ipv6 ? value : value[1..close];
        }

        var slash = value.IndexOf('/', StringComparison.Ordinal);
        if (IsIpv6(slash < 0 ? value : value[..slash]))
        {
            ipv6 = true;
            return value;
        }

        var colon = value.IndexOf(':', StringComparison.Ordinal);
        if (colon > 0 && colon == value.LastIndexOf(':'))
        {
            var port = value[(colon + 1)..];
            var end = port.IndexOf('/', StringComparison.Ordinal);
            port = end < 0 ? port : port[..end];
            if (port.Length is > 0 and <= 5 && port.All(char.IsAsciiDigit))
            {
                return value[..colon];
            }
        }

        return value;

        static bool IsIpv6(string text) => System.Net.IPAddress.TryParse(text, out var address)
            && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
    }

    private void AddCard(BoardCard card, BoardColumn? column, BoardFolder? folder)
    {
        _cards.Add(card);
        if (folder is null)
        {
            column!.Cards.Add(card);
            column.NewValue = "";
        }
        else
        {
            card.FolderId = folder.Id;
            folder.Cards.Add(card);
            folder.NewValue = "";
            folder.IsExpanded = true;
        }

        Dirty = true;
        Message = null;
    }

    private bool CanAddGroup => _loaded;

    [RelayCommand(CanExecute = nameof(CanAddGroup))]
    private void AddGroup()
    {
        var name = UniqueGroupName("Балансировка");
        Groups.Add(GroupItem.From(new TunnelGroupSetting { Name = name }, _settings.Profiles, MarkDirty));
        Dirty = true;
        RebuildColumns();
    }

    [RelayCommand]
    private async Task RemoveGroupAsync(GroupItem group)
    {
        var cards = Columns.FirstOrDefault(c => c.Target == RouteTarget.Group(group.Id))?.Cards.Count ?? 0;
        var detail = cards > 0 ? $" Карточки из её колонки ({cards}) перейдут в «Напрямую» — мимо VPN." : "";
        if (!await Main.Confirm("Удалить группу?", $"Группа «{group.Name}» будет удалена после сохранения доски.{detail}", "Удалить"))
        {
            return;
        }

        Groups.Remove(group);
        Dirty = true;
        RebuildColumns();
    }

    private string UniqueGroupName(string name)
    {
        var candidate = name;
        for (var i = 2; Groups.Any(g => string.Equals(g.Name, candidate, StringComparison.OrdinalIgnoreCase)); i++)
        {
            candidate = $"{name} {i}";
        }

        return candidate;
    }

    /// <summary>Сохранение с проверкой службой: конфликты правил объясняются текстом ошибки.</summary>
    [RelayCommand(CanExecute = nameof(CanSave))]
    private Task SaveAsync() => RunAsync(async () =>
    {
        // Доска сохраняется целиком: без загрузки на ней нет ни карточек, ни правил, и сохранение отправило бы
        // весь трафик напрямую и стёрло правила пользователя.
        if (!_loaded)
        {
            ShowMessage("Доска ещё не загружена из службы: нажмите «Отменить изменения», когда служба ответит, и повторите правку.", isError: true);
            return null;
        }

        _saving++;
        _saveGeneration++;
        RefreshBoardCommands();
        try
        {
            return await SaveBoardAsync();
        }
        finally
        {
            _saving--;
            _saveGeneration++;
            RefreshBoardCommands();
        }
    });

    /// <summary>Сколько мест назначения перечисляется в подтверждении: в папке бывают сотни правил, окно с ними не поместилось бы на экран.</summary>
    private const int DirectNamesInConfirm = 10;

    private async Task<string?> SaveBoardAsync()
    {
        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        if (IsChangedElsewhere(fresh))
        {
            return null;
        }

        // Правки, сделанные после сборки запроса, в него не попали: отметка несохранённых правок остаётся.
        var edits = EditGeneration;
        var updated = BoardSettings(fresh);
        if (BoardNewlyDirect(fresh, updated) is { Count: > 0 } direct)
        {
            IReadOnlyList<string> names = direct.Count <= DirectNamesInConfirm
                ? direct
                : [.. direct.Take(DirectNamesInConfirm), string.Create(CultureInfo.InvariantCulture, $"и ещё {direct.Count - DirectNamesInConfirm}")];
            if (!await Main.Confirm("Трафик пойдёт мимо VPN", ConnectionsViewModel.RoutingChangeText(names, []), "Сохранить"))
            {
                // Отказ - не отмена правок: карточки остаются там, куда их перенесли, доска - несохранённой.
                return null;
            }

            // Пока окно подтверждения было открыто, настройки и доска могли измениться: сохраняем поверх свежих,
            // и только если мимо VPN не уходит ничего сверх подтверждённого.
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (IsChangedElsewhere(fresh))
            {
                return null;
            }

            edits = EditGeneration;
            updated = BoardSettings(fresh);
            if (BoardNewlyDirect(fresh, updated).Except(direct).Any())
            {
                ShowMessage("Доска изменилась, пока было открыто подтверждение: сохраните её ещё раз.", isError: true);
                return null;
            }
        }

        var response = await Service.CommandAsync(new SaveSettingsRequest(updated, SettingsSerializer.Revision(fresh)));
        // Нормализуем именно отправленный снимок. Повторное чтение могло бы уже получить чужие правки,
        // которых на доске нет, и незаметно сделать их основой следующей проверки конфликта.
        _settings = SettingsSerializer.Normalize(updated);
        if (edits == EditGeneration)
        {
            Dirty = false;
        }

        // Неразбираемый ответ — служба другой версии («версии не совпадают»), а не «файл повреждён».
        var warnings = Service.ResultOf<List<string>>(response) ?? [];
        return warnings.Count > 0 ? "Сохранено. " + string.Join(" ", warnings) : "Сохранено и применено.";
    }

    /// <summary>
    /// Что после сохранения доски пойдёт мимо VPN. Список обхода без своей цели идёт вместе с «Остальным интернетом»,
    /// поэтому его цель подставляется явно: иначе перенос его карточки в «Напрямую» остался бы без предупреждения.
    /// </summary>
    private static IReadOnlyList<string> BoardNewlyDirect(AppSettings before, AppSettings after) =>
        [.. ConnectionEdits.NewlyDirect(WithBypassTarget(before), WithBypassTarget(after)),
            .. before.NetworkRoutes.Where(n => after.DefaultTarget == RouteTarget.Direct
                && !after.NetworkRoutes.Any(r => r.Adapter == n.Adapter && r.Gateway == n.Gateway))
                .Select(n => "Остальной интернет в сети " + n.Name)];

    private static AppSettings WithBypassTarget(AppSettings settings) => settings with { BypassTarget = settings.BypassTarget ?? settings.DefaultTarget };

    /// <summary>Маршрутизацию поменяли в другом месте: доска пересобрана под свежие настройки, показано пояснение, сохранять нельзя.</summary>
    private bool IsChangedElsewhere(AppSettings fresh)
    {
        if (RoutingPart(fresh) == RoutingPart(_settings))
        {
            return false;
        }

        // Маршрутизацию поменяли в другом месте после загрузки доски («Подключить» назначило опорное подключение,
        // редактор подключения, «Выключить совсем»): доска сохраняется целиком и молча вернула бы прежнее. Второе нажатие
        // записывает доску поверх осознанно: прежний снимок заменён свежим, а колонки, группы и карточки сетей
        // шлюза пересобраны под него — иначе карточки выключенного подключения служба отклоняла бы всегда.
        _settings = fresh;
        var moved = AdoptProfiles(fresh);
        ShowMessage("Маршрутизация изменилась в другом месте после открытия этой страницы (например, кнопка «Подключить» назначила опорное "
            + "подключение или подключение выключено). "
            + (moved ? "Часть карточек вела в выключенное подключение или удалённую группу и перенесена в «Напрямую». " : "")
            + "Нажмите «Сохранить» ещё раз, чтобы записать доску поверх, или «Отменить изменения», чтобы загрузить актуальную.", isError: true);
        return true;
    }

    /// <summary>Свежие настройки службы с маршрутизацией доски.</summary>
    private AppSettings BoardSettings(AppSettings fresh)
    {
        return fresh with
        {
            // Участники — только подключения, которые ещё существуют и включены: доска могла устареть.
            Groups = Groups.Select(g => g.ToSetting()).Select(g => g with { Members = g.Members.Where(m => fresh.Profile(m) is { Role: not ProfileRole.Off }).ToList() }).ToList(),
            RoutingFolders = _folders.Select(f => f.ToSetting()).ToList(),
            DefaultTarget = TargetOf(CardKind.Default),
            GeoTarget = TargetOf(CardKind.Geo),
            BypassTarget = BypassTargetToSave(),
            NetworkRoutes = NetworkProfiles.ToList(),
            Rules = _cards.Where(c => c.Kind == CardKind.Network)
                .Select(c => new UserRuleSetting { Cidr = c.Title, Target = FolderOf(c)?.Target ?? c.Target, Comment = c.Subtitle, FolderId = FolderOf(c)?.Id, Priority = c.Priority }).ToList(),
            DomainRules = _cards.Where(c => c.Kind == CardKind.Domain)
                .Select(c => new DomainRuleSetting { Suffix = c.Title, Target = FolderOf(c)?.Target ?? c.Target, Comment = c.Subtitle, FolderId = FolderOf(c)?.Id, Priority = c.Priority }).ToList(),
            Profiles = fresh.Profiles.Select(p => _cards.Find(c => c.Kind == CardKind.ServerNetworks && c.ProfileId == p.Id) is { } card
                ? p with
                {
                    AnyConnect = p.AnyConnect with
                    {
                        ServerNetworksTarget = card.Target == RouteTarget.Tunnel(p.Id) ? null : card.Target,
                        UserRulesOverrideServerNetworks = card.UserRulesWin,
                    },
                }
                : p).ToList(),
        };
    }

    /// <summary>
    /// Пересобирает доску под подключения свежих настроек, сохраняя правки пользователя: состав групп,
    /// карточки сетей шлюза и колонки. Карточки, чья цель исчезла, уходят в «Напрямую» с отметкой правки.
    /// Возвращает, пришлось ли что-то перенести.
    /// </summary>
    private bool AdoptProfiles(AppSettings fresh)
    {
        var edits = EditGeneration;
        var groups = Groups.Select(g => g.ToSetting()).ToList();
        Groups.Clear();
        foreach (var group in groups)
        {
            Groups.Add(GroupItem.From(group, fresh.Profiles, MarkDirty));
        }

        var gateways = fresh.Profiles.Where(p => p is { Protocol: VpnProtocol.AnyConnect } && p.Role != ProfileRole.Off).ToList();
        _cards.RemoveAll(c => c.Kind == CardKind.ServerNetworks && !gateways.Exists(p => p.Id == c.ProfileId));
        _cards.AddRange(gateways.Where(p => !_cards.Exists(c => c.Kind == CardKind.ServerNetworks && c.ProfileId == p.Id)).Select(GatewayCard));
        RebuildColumns();
        return edits != EditGeneration;
    }

    private RouteTarget TargetOf(CardKind kind) => _cards.Find(c => c.Kind == kind)?.Target ?? RouteTarget.Direct;

    /// <summary>Часть настроек, которую показывает и сохраняет доска: по ней видно, что её поменяли в другом месте.</summary>
    internal static string RoutingPart(AppSettings settings) => System.Text.Json.JsonSerializer.Serialize(new
    {
        settings.DefaultTarget,
        settings.NetworkRoutes,
        settings.GeoTarget,
        settings.BypassTarget,
        settings.Rules,
        settings.DomainRules,
        settings.RoutingFolders,
        settings.Groups,
        Profiles = settings.Profiles.Select(p => new { p.Id, p.Role, p.AnyConnect.ServerNetworksTarget, p.AnyConnect.UserRulesOverrideServerNetworks }),
    }, JsonDefaults.Compact);

    /// <summary>
    /// Цель списка обхода для сохранения. Список, который шёл туда же, куда «остальной интернет» (цель не задана),
    /// и остался с ним в одной колонке, так и остаётся без своей цели: иначе сохранение доски тихо закрепило бы
    /// его за прежней колонкой, и он перестал бы следовать за «остальным интернетом» при его смене.
    /// </summary>
    private RouteTarget? BypassTargetToSave()
    {
        var bypass = TargetOf(CardKind.Bypass);
        return _settings.BypassTarget is null && bypass == TargetOf(CardKind.Default) ? null : bypass;
    }

    /// <summary>
    /// «Отменить изменения»: правки доски стираются, поэтому сначала подтверждение (как на «Подключениях»).
    /// Во время сохранения перечитывание всё равно отбрасывается (см. <see cref="LoadAsync"/>), спрашивать незачем.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanReload))]
    private Task ReloadAsync() => RunAsync(async () =>
    {
        if (Dirty && _saving == 0 && !await Main.Confirm("Отменить изменения доски?",
                "Все несохранённые перемещения, новые правила, папки и группы будут потеряны.", "Отменить изменения"))
        {
            return null;
        }

        return await LoadAsync() ? "Доска возвращена к сохранённому виду." : null;
    });

    public override bool HasUnsavedChanges => Dirty;

    /// <summary>
    /// Переименование папки: отметка правки ставится на каждом символе, но результаты поиска не пересобираются —
    /// иначе поле названия в них пересоздавалось бы и теряло фокус посреди ввода.
    /// </summary>
    internal void MarkRenamed() => MarkPriorityChanged();

    /// <summary>Сводка второго списка. Служба присылает её одной записью — плоские поля остались за RU-базой.</summary>
    private void SyncBypass(GeoListStatusDto? bypass)
    {
        _bypassPendingRevision = bypass?.PendingRevision;
        if (bypass is null)
        {
            BypassPending = null;
            return;
        }

        BypassSummary = bypass.Revision is null
            ? "Список не загружен — заблокированные ресурсы идут по общим правилам."
            : $"IPv4: {Format.Number(bypass.V4Count)} сетей, IPv6: {Format.Number(bypass.V6Count)}. Загружен {Format.Local(bypass.DownloadedUtc)}, версия {bypass.Revision[..Math.Min(12, bypass.Revision.Length)]}.";
        BypassChecks = $"Последняя проверка: {Format.Local(bypass.LastCheckUtc)} — {bypass.LastResult ?? "нет данных"}. Следующая: {Format.Local(bypass.NextCheckUtc)}.";
        BypassPending = bypass.PendingRevision is null ? null : $"Новый список ждёт подтверждения: {bypass.PendingReason}";
        BypassSkipped = bypass.SkippedCount;
    }

    [RelayCommand]
    public Task UpdateGeoAsync() => RunAsync(() => Service.CommandAsync(new GeoUpdateNowRequest()), "Проверка базы выполнена.");

    [RelayCommand]
    public Task UpdateBypassAsync() => RunAsync(
        () => Service.CommandAsync(new GeoUpdateNowRequest { List = GeoListKind.Bypass }), "Проверка списка обхода блокировок выполнена.");

    [RelayCommand]
    private Task RollbackBypassAsync() => RunAsync(
        () => Service.CommandAsync(new GeoRollbackRequest { List = GeoListKind.Bypass }), "Возвращён предыдущий список; заменённая версия больше не предлагается.");

    [RelayCommand]
    private Task AcceptBypassAsync() => RunAsync(
        () => Service.CommandAsync(new GeoAcceptPendingRequest(_bypassPendingRevision) { List = GeoListKind.Bypass }), "Новый список принят.");

    [RelayCommand]
    private Task RejectBypassAsync() => RunAsync(
        () => Service.CommandAsync(new GeoRejectPendingRequest(_bypassPendingRevision) { List = GeoListKind.Bypass }), "Новый список отклонён.");

    [RelayCommand]
    private Task ClearBypassSkippedAsync() => RunAsync(
        () => Service.CommandAsync(new GeoClearSkippedRequest { List = GeoListKind.Bypass }), "Отклонённые версии списка снова будут предлагаться.");

    [RelayCommand]
    private Task RollbackGeoAsync() => RunAsync(() => Service.CommandAsync(new GeoRollbackRequest()), "Возвращена предыдущая база; заменённая версия больше не предлагается.");

    [RelayCommand]
    private Task AcceptGeoAsync() => RunAsync(() => Service.CommandAsync(new GeoAcceptPendingRequest(_geoPendingRevision)), "Новая база принята.");

    [RelayCommand]
    private Task RejectGeoAsync() => RunAsync(() => Service.CommandAsync(new GeoRejectPendingRequest(_geoPendingRevision)), "Новая база отклонена.");

    [RelayCommand]
    private Task ClearSkippedAsync() => RunAsync(() => Service.CommandAsync(new GeoClearSkippedRequest()), "Отклонённые версии базы снова будут предлагаться.");

    [RelayCommand]
    private Task ImportGeoAsync() => RunAsync(async () =>
    {
        var dialog = new OpenFileDialog { Filter = "Список CIDR|*.txt;*.lst|Все файлы|*.*" };
        if (dialog.ShowDialog() != true)
        {
            return null;
        }

        // Размер проверяется до подтверждения: файл, который служба не примет, не должен доходить до вопроса.
        var request = await GeoImportFile.ReadAsync(dialog.FileName);
        if (!await Main.Confirm("Импортировать RU-базу?",
                $"Сети из файла «{Path.GetFileName(dialog.FileName)}» сразу заменят текущую базу и пойдут туда же, куда «Россия (RU-база)» — обычно напрямую, мимо VPN. "
                + "Проверка резких изменений для файла не выполняется. Импортируйте только список из надёжного источника.", "Импортировать"))
        {
            return null;
        }

        await Service.CommandAsync(request);
        return "База импортирована.";
    });
}

public enum CardKind
{
    Default,
    Geo,

    /// <summary>Список адресов заблокированных ресурсов: слой поверх RU-базы.</summary>
    Bypass,

    Network,
    Domain,

    /// <summary>Сети, которые назначает шлюз AnyConnect: всегда на доске, пока подключение включено.</summary>
    ServerNetworks,
}

/// <summary>Колонка доски: одна цель маршрутизации.</summary>
public sealed partial class BoardColumn : ObservableObject
{
    private readonly RoutingViewModel _board;

    public BoardColumn(RoutingViewModel board, RouteTarget target, string title, string subtitle, Views.StateTone tone)
    {
        _board = board;
        Target = target;
        Title = title;
        Subtitle = subtitle;
        Tone = tone;
    }

    public RouteTarget Target { get; }

    /// <summary>Колонка подключения AnyConnect: «Остальной интернет» и RU-база сюда не переносятся.</summary>
    public bool IsAnyConnect { get; init; }

    [ObservableProperty]
    private string _title;

    /// <summary>Отдельные карточки и папки правил; правила внутри папок здесь не дублируются.</summary>
    public ObservableCollection<BoardEntry> Cards { get; } = [];

    /// <summary>Имя колонки для экранного диктора.</summary>
    public override string ToString() => Title;

    [ObservableProperty]
    private string _subtitle;

    [ObservableProperty]
    private Views.StateTone _tone;

    [ObservableProperty]
    private string _newValue = "";

    /// <summary>Принимает перенесённую карточку или папку.</summary>
    public void Accept(BoardEntry entry) => _board.Move(entry, this);

    [RelayCommand]
    private void Add() => _board.Add(this, NewValue);

    [RelayCommand]
    private void CreateFolder() => _board.CreateFolder(this);
}

/// <summary>Общие действия отдельной карточки и папки на доске.</summary>
public abstract partial class BoardEntry : ObservableObject
{
    protected BoardEntry(RoutingViewModel board, RouteTarget target)
    {
        Board = board;
        Target = target;
    }

    protected RoutingViewModel Board { get; }

    public static IReadOnlyList<ChoiceItem<RoutePriority>> Levels { get; } =
    [
        new(RoutePriority.Low, "Низкий"),
        new(RoutePriority.Normal, "Обычный"),
        new(RoutePriority.High, "Высокий"),
    ];

    public static IReadOnlyList<ChoiceItem<RoutePriority>> RuleLevels { get; } =
        [new(RoutePriority.Inherit, "Авто"), .. Levels];

    [ObservableProperty]
    private RoutePriority _priority;

    partial void OnPriorityChanged(RoutePriority value) => Board.MarkPriorityChanged();

    public abstract string Title { get; }

    public RouteTarget Target { get; set; }

    /// <summary>Перенесённому элементу фокус клавиатуры переходит в новую колонку.</summary>
    internal bool FocusOnLoad { get; set; }

    /// <summary>Колонки для меню «Переместить в…»: работает без мыши и с экранным диктором.</summary>
    public IReadOnlyList<BoardColumn> MoveTargets => Board.Columns.Where(c => (c.Target != Target || this is BoardCard { FolderId: not null }) && RoutingViewModel.CanMove(this, c)).ToList();

    /// <summary>Списки целей меню зависят от доски: после смены колонок или папок привязка должна перечитать их.</summary>
    internal void RaiseTargetsChanged()
    {
        OnPropertyChanged(nameof(MoveTargets));
        OnPropertyChanged(nameof(FolderTargets));
    }

    /// <summary>Папки для меню "В папку..."; у папки такого меню нет.</summary>
    public virtual IReadOnlyList<BoardFolder> FolderTargets => [];

    [RelayCommand]
    private void MoveTo(BoardColumn column) => Board.Move(this, column);
}

/// <summary>Сворачиваемая папка сетей и доменов с общей целью маршрутизации.</summary>
public sealed partial class BoardFolder : BoardEntry
{
    public BoardFolder(RoutingViewModel board, Guid id, string name, RouteTarget target)
        : base(board, target)
    {
        Id = id;
        _name = name;
        Priority = RoutePriority.Normal;
        Cards.CollectionChanged += (_, _) => OnPropertyChanged(nameof(Summary));
    }

    public Guid Id { get; }

    [ObservableProperty]
    private string _name;

    public override string Title => Name;

    public ObservableCollection<BoardCard> Cards { get; } = [];

    public string Summary => Format.Count(Cards.Count, "правило", "правила", "правил");

    [ObservableProperty]
    private bool _isExpanded;

    public SymbolRegular ToggleSymbol => IsExpanded ? SymbolRegular.ChevronDown24 : SymbolRegular.ChevronRight24;

    [ObservableProperty]
    private string _newValue = "";

    public override string ToString() => $"{Name}, папка, {Summary}";

    partial void OnNameChanged(string value)
    {
        OnPropertyChanged(nameof(Title));
        Board.MarkRenamed();
    }

    partial void OnIsExpandedChanged(bool value) => OnPropertyChanged(nameof(ToggleSymbol));

    public RoutingFolderSetting ToSetting() => new() { Id = Id, Name = Name.Trim(), Target = Target, Priority = Priority };

    [RelayCommand]
    private void Toggle() => IsExpanded = !IsExpanded;

    [RelayCommand]
    private void Add() => Board.Add(this, NewValue);

    [RelayCommand]
    private void Remove() => Board.RemoveFolder(this);
}

/// <summary>Карточка доски: что именно направляется в колонку.</summary>
public sealed partial class BoardCard : BoardEntry
{
    public BoardCard(RoutingViewModel board, CardKind kind, string title, string? subtitle, RouteTarget target, bool userRulesWin = true)
        : base(board, target)
    {
        _userRulesWin = userRulesWin;
        Kind = kind;
        Title = title;
        _subtitle = subtitle;
    }

    public CardKind Kind { get; }

    public override string Title { get; }

    /// <summary>Подключение AnyConnect, чьи сети несёт карточка.</summary>
    public Guid? ProfileId { get; init; }

    [ObservableProperty]
    private string? _subtitle;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInFolder))]
    [NotifyPropertyChangedFor(nameof(ShowKind))]
    private Guid? _folderId;

    public bool IsInFolder => FolderId is not null;

    /// <summary>Внутри папки тип не повторяется в каждой строке; для диктора он остаётся в ToString().</summary>
    public bool ShowKind => !IsInFolder && KindText.Length > 0;

    public override IReadOnlyList<BoardFolder> FolderTargets => Board.FolderTargetsFor(this);

    /// <summary>Для карточки сетей шлюза: ручные правила важнее этих сетей.</summary>
    [ObservableProperty]
    private bool _userRulesWin = true;

    public bool IsServerNetworks => Kind == CardKind.ServerNetworks;

    partial void OnUserRulesWinChanged(bool value) => Board.MarkDirty();

    /// <summary>Имя элемента для экранного диктора.</summary>
    public override string ToString() => KindText.Length > 0 ? $"{Title}, {KindText}" : Title;

    /// <summary>Сети и домены можно удалить; «Остальной интернет» и RU-база всегда есть на доске.</summary>
    public bool CanRemove => Kind is CardKind.Network or CardKind.Domain;

    public string KindText => Kind switch
    {
        // У «Остального интернета» и RU-базы вид уже ясен из названия: подпись не повторяется.
        CardKind.Default => "",
        CardKind.Geo => "",
        CardKind.Bypass => "",
        CardKind.Network => "Сеть",
        CardKind.ServerNetworks => "Назначает шлюз",
        _ => "Домен",
    };

    [RelayCommand]
    private void MoveToFolder(BoardFolder folder) => Board.MoveToFolder(this, folder);

    [RelayCommand]
    private void Extract() => Board.Extract(this);

    [RelayCommand]
    private void Remove() => Board.Remove(this);
}

/// <summary>Группа подключений с распределением нагрузки.</summary>
public sealed partial class GroupItem : ObservableObject
{
    private Action? _changed;

    public Guid Id { get; private init; } = Guid.NewGuid();

    public ObservableCollection<GroupMember> Members { get; } = [];

    [ObservableProperty]
    private string _name = "";

    [ObservableProperty]
    private bool _failover;

    public string Summary => (Failover ? "Резерв: " : "Балансировка: ") +
        (Members.Count(m => m.Included) is var count && count > 0 ? Format.Count(count, "подключение", "подключения", "подключений") : "участники не выбраны");

    public override string ToString() => $"{Name}, {Summary}";

    public static GroupItem From(TunnelGroupSetting setting, IReadOnlyList<ConnectionProfile> profiles, Action changed)
    {
        var item = new GroupItem
        {
            Id = setting.Id,
            Name = setting.Name,
            Failover = setting.Mode == BalanceMode.Failover,
        };
        // Порядок участников важен для резерва: сначала выбранные в сохранённом порядке, затем остальные.
        var order = setting.Members.Select((id, index) => (id, index)).DistinctBy(m => m.id).ToDictionary(m => m.id, m => m.index);
        // AnyConnect в группы не входит: его сеанс зависит от входа пользователя.
        foreach (var profile in profiles.Where(p => p.Role != ProfileRole.Off && VpnProtocols.UsesRas(p.Protocol)).OrderBy(p => order.GetValueOrDefault(p.Id, int.MaxValue)))
        {
            var member = new GroupMember(profile.Id, profile.Name) { Included = setting.Members.Contains(profile.Id) };
            member.PropertyChanged += (_, _) =>
            {
                changed();
                item.OnPropertyChanged(nameof(Summary));
            };
            item.Members.Add(member);
        }

        item._changed = changed;
        return item;
    }

    public TunnelGroupSetting ToSetting() => new()
    {
        Id = Id,
        Name = Name.Trim(),
        Mode = Failover ? BalanceMode.Failover : BalanceMode.Distribute,
        Members = Members.Where(m => m.Included).Select(m => m.ProfileId).ToList(),
    };

    partial void OnNameChanged(string value) => _changed?.Invoke();

    partial void OnFailoverChanged(bool value)
    {
        _changed?.Invoke();
        OnPropertyChanged(nameof(Summary));
    }
}

public sealed partial class GroupMember(Guid profileId, string name) : ObservableObject
{
    public Guid ProfileId { get; } = profileId;

    public string Name { get; } = name;

    [ObservableProperty]
    private bool _included;
}

/// <summary>Найденная карточка, папка или пустая колонка; подпись «где» меняется при переносе.</summary>
public sealed partial class RouteSearchResult(object key, BoardEntry? entry, string location) : ObservableObject
{
    /// <summary>Что найдено: карточка, папка или (для пустой колонки) сама колонка.</summary>
    internal object Key { get; } = key;

    public BoardEntry? Entry { get; } = entry;

    [ObservableProperty]
    private string _location = location;
}

public sealed record ChoiceItem<T>(T Value, string Text)
{
    public override string ToString() => Text;
}
