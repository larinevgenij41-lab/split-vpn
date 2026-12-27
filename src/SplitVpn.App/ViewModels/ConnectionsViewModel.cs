using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Text.Json;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using SplitVpn.App.Services;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.OpenConnect;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using Wpf.Ui.Controls;

namespace SplitVpn.App.ViewModels;

/// <summary>Поле формы подключения с ошибкой ввода: в него переводится курсор.</summary>
public enum EditorField
{
    None,
    UserName,

    /// <summary>Поля блока «Параметры входа и безопасности»: блок раскрывается.</summary>
    Security,
}

/// <summary>Подключения: список профилей, редактирование, пароль, роль туннеля, импорт и экспорт без секретов.</summary>
public sealed partial class ConnectionsViewModel : PageViewModel
{
    public ConnectionsViewModel(MainViewModel main)
        : base(main, "Подключения", SymbolRegular.PlugConnected24)
    {
        // Отметка несохранённых правок страницы: любой черновик (новый или изменённый профиль) — с паролями и ключами.
        Profiles.CollectionChanged += (_, e) =>
        {
            foreach (var item in e.NewItems?.OfType<ProfileItem>() ?? [])
            {
                // Clear() не сообщает об убранных строках: черновик, вернувшийся в список после перечитывания, не подписывается дважды.
                item.PropertyChanged -= OnProfileChanged;
                item.PropertyChanged += OnProfileChanged;
            }

            foreach (var item in e.OldItems?.OfType<ProfileItem>() ?? [])
            {
                item.PropertyChanged -= OnProfileChanged;
            }

            RefreshUnsaved();
            // Перестановка, добавление и удаление меняют края списка и наличие строк: кнопки под списком пересчитываются.
            RefreshListCommands();
        };
    }

    /// <summary>Доступность кнопок под списком: им нужна выбранная строка, а «Выше» и «Ниже» — ещё и сосед.</summary>
    private void RefreshListCommands()
    {
        MoveUpCommand.NotifyCanExecuteChanged();
        MoveDownCommand.NotifyCanExecuteChanged();
        CopyCommand.NotifyCanExecuteChanged();
        DeleteCommand.NotifyCanExecuteChanged();
        ExportCommand.NotifyCanExecuteChanged();
    }

    /// <summary>
    /// «Выше» и «Ниже» работают с выбранной строкой, а не с параметром кнопки: доступность пересчитывается в
    /// OnSelectedChanged, когда поле уже новое, а привязка параметра ещё указывала бы на прежнюю строку.
    /// </summary>
    private bool CanMoveUp => Selected is { } item && Profiles.IndexOf(item) > 0;

    private bool CanMoveDown => Selected is { } item && Profiles.IndexOf(item) is var at && at >= 0 && at < Profiles.Count - 1;

    private bool CanEditSelected => Selected is not null;

    /// <summary>Экспортировать есть что, только когда список не пуст.</summary>
    private bool CanExport => Profiles.Count > 0;

    public ObservableCollection<ProfileItem> Profiles { get; } = [];

    private bool _hasUnsavedChanges;

    public override bool HasUnsavedChanges => _hasUnsavedChanges;

    private void OnProfileChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(ProfileItem.IsDirty) or nameof(ProfileItem.IsNew))
        {
            RefreshUnsaved();
        }

        if ((e.PropertyName is nameof(ProfileItem.IsNew) or nameof(ProfileItem.Role)) && ReferenceEquals(sender, Selected))
        {
            OnPropertyChanged(nameof(ShowDefaultTakeoverHint));
        }
    }

    private void RefreshUnsaved()
    {
        var unsaved = Profiles.Any(p => p.IsDirty || p.IsNew);
        if (unsaved != _hasUnsavedChanges)
        {
            _hasUnsavedChanges = unsaved;
            OnPropertyChanged(nameof(HasUnsavedChanges));
        }
    }

    /// <summary>Запрос фокуса на поле «Адрес VPN-сервера»: ошибка адреса переводит туда курсор.</summary>
    [ObservableProperty]
    private int _serverFocusToken;

    /// <summary>Запрос фокуса на поле «Имя пользователя»: ошибка в имени переводит туда курсор.</summary>
    [ObservableProperty]
    private int _userNameFocusToken;

    public ObservableCollection<AdapterDto> Adapters { get; } = [];

    /// <summary>
    /// Роли подключения. Опорное — одно: по его настройке «Сетевой адаптер» служба выбирает основной адаптер, а
    /// ставшее опорным забирает «Остальной интернет», если тот не назначен VPN (<see cref="AppSettings.DefaultFollowsNewPrimary"/>).
    /// DNS по умолчанию и защита при обрыве следуют за «Остальным интернетом», а не за ролью.
    /// </summary>
    public static IReadOnlyList<ChoiceItem<ProfileRole>> Roles { get; } =
    [
        new(ProfileRole.Off, "Выключено"),
        new(ProfileRole.Primary, "Опорное"),
        new(ProfileRole.Secondary, "Дополнительное"),
    ];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    private ProfileItem? _selected;

    // Черновик принадлежит профилю, а не общему полю редактора. В настройки и экспорт он не попадает.
    public string Password
    {
        get => Selected?.PasswordDraft ?? "";
        set
        {
            if (Selected is { } item && item.PasswordDraft != value)
            {
                item.PasswordDraft = value;
                OnPropertyChanged();
            }
        }
    }

    [ObservableProperty]
    private int _editorFocusToken;

    /// <summary>
    /// Список хотя бы раз получен от службы. До этого пустой список - ещё не ответ, а загрузка: подпись
    /// "Подключений пока нет" показывается только после него.
    /// </summary>
    [ObservableProperty]
    private bool _loaded;

    [ObservableProperty]
    private string _initialLoadText = "Загрузка подключений…";

    public bool HasSelection => Selected is not null;

    partial void OnSelectedChanged(ProfileItem? oldValue, ProfileItem? newValue)
    {
        // Редактор один на все профили: блок параметров безопасности раскрывается по нуждам открытого профиля.
        newValue?.Security.ResetDetailsExpanded();
        OnPropertyChanged(nameof(Password));
        OnPropertyChanged(nameof(ShowDefaultTakeoverHint));
        RefreshListCommands();
    }

    public override Task OnOpenedAsync() => RunAsync(LoadAsync);

    /// <summary>
    /// Последнее начатое перечитывание: «Добавить подключение» с главной дожидается идущего, а не запускает второе
    /// (перечитывание от перехода на страницу, начатое позже, всё равно может пойти вторым).
    /// </summary>
    private Task? _loading;

    /// <summary>
    /// «Остальной интернет» перейдёт на подключение, которое станет опорным (по последним прочитанным настройкам,
    /// <see cref="AppSettings.DefaultFollowsNewPrimary"/>): форма нового опорного подключения об этом говорит.
    /// </summary>
    private bool _defaultFollowsNewPrimary;

    /// <summary>
    /// Пояснение в форме: подключение, которое становится опорным (новое или сохранённое с другой ролью), заберёт
    /// «Остальной интернет». Для сохранённого это и единственное предупреждение, когда опорного нет: подтверждения
    /// смены опорного тогда не бывает — понижать некого.
    /// </summary>
    public bool ShowDefaultTakeoverHint => _defaultFollowsNewPrimary
        && Selected is { Role: ProfileRole.Primary } item && (item.IsNew || item.SavedRole != ProfileRole.Primary);

    /// <summary>
    /// Перечитывает профили из службы. Несохранённые правки (новые и изменённые профили) остаются как есть:
    /// переход между страницами и сохранение другого профиля их не теряют. Набранный пароль и ключ IPsec
    /// сохраняются отдельно у каждого изменённого профиля.
    /// </summary>
    public Task LoadAsync()
    {
        var loading = LoadCoreAsync();
        _loading = loading;
        return loading;
    }

    private async Task LoadCoreAsync()
    {
        InitialLoadText = "Загрузка подключений…";
        AppSettings settings;
        try { settings = await Service.RequestAsync<AppSettings>(new GetSettingsRequest()); }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            InitialLoadText = "Не удалось загрузить подключения.";
            throw;
        }
        List<AdapterDto> adapters;
        try { adapters = await Service.RequestAsync<List<AdapterDto>>(new GetAdaptersRequest()); }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            adapters = [.. Adapters];
            ShowMessage("Список адаптеров недоступен. " + ex.Message, isError: true);
        }
        if (!adapters.SequenceEqual(Adapters))
        {
            // Список меняется только при реальном изменении. Сброс списка сбрасывает выбор адаптера в форме,
            // и список выбора записал бы в открытый профиль пустое значение как правку пользователя.
            void Replace()
            {
                Adapters.Clear();
                foreach (var adapter in adapters)
                {
                    Adapters.Add(adapter);
                }
            }

            if (Selected is { } open)
            {
                open.PreserveAdapterChoice(Replace);
            }
            else
            {
                Replace();
            }
        }

        var selectedId = Selected?.Id;
        var edited = Profiles.Where(p => p.IsNew || p.IsDirty).ToDictionary(p => p.Id);
        var items = settings.Profiles.Select(p => edited.Remove(p.Id, out var kept) ? kept : ProfileItem.From(p)).ToList();
        items.AddRange(edited.Values);
        Profiles.Clear();
        foreach (var item in items)
        {
            Profiles.Add(item);
        }
        RenumberProfiles();
        Selected = Profiles.FirstOrDefault(p => p.Id == selectedId) ?? Profiles.FirstOrDefault();

        // «Добавить», нажатое до первого ответа службы, создаёт черновик выключенным: что он первый, тогда ещё не
        // известно. Список пуст — черновик первый и становится опорным, как созданный после загрузки.
        if (!Loaded && settings.Profiles.Count == 0 && Profiles is [{ IsNew: true } first])
        {
            first.PromoteAsFirstConnection();
        }

        _defaultFollowsNewPrimary = settings.DefaultFollowsNewPrimary();
        OnPropertyChanged(nameof(ShowDefaultTakeoverHint));
        Loaded = true;
        OnStatus(Main.Status);

        OnPropertyChanged(nameof(Password));
    }

    /// <summary>Состояние туннелей из службы: переключатель в строке показывает то же, что главная.</summary>
    public override void OnStatus(StatusDto? status)
    {
        foreach (var item in Profiles)
        {
            var tunnel = status?.Tunnels.FirstOrDefault(t => t.ProfileId == item.Id);
            item.Paused = tunnel?.Paused ?? false;
            item.CanToggle = tunnel is not null && status?.State != ConnectionState.Disconnected;
        }
    }

    /// <summary>Включает или отключает подключение прямо сейчас, не трогая настройки.</summary>
    [RelayCommand]
    private async Task ToggleAsync(ProfileItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.IsNew)
        {
            ShowMessage("Сначала сохраните подключение.", isError: true);
            return;
        }

        if (!item.Paused && Main.Status?.Tunnels.Any(t => t.ProfileId == item.Id && t.IsAnchor) == true
            && !await Main.Home.ConfirmAnchorOffAsync(item.Name)) { return; }
        await Main.RunCommandAsync(new SetTunnelPausedRequest(item.Id, !item.Paused));
    }

    /// <summary>Поднимать раньше: порядок списка задаёт и вид на экране, и очерёдность подъёма.</summary>
    [RelayCommand(CanExecute = nameof(CanMoveUp))]
    private Task MoveUpAsync() => MoveAsync(Selected, -1);

    [RelayCommand(CanExecute = nameof(CanMoveDown))]
    private Task MoveDownAsync() => MoveAsync(Selected, +1);

    /// <summary>
    /// Переставляет строку и сразу сохраняет порядок. Перестановка идёт через <see cref="ObservableCollection{T}.Move"/>:
    /// экземпляры те же, ни одно свойство профиля не меняется, поэтому несохранённых правок не появляется.
    /// </summary>
    public Task MoveAsync(ProfileItem? item, int offset)
    {
        if (item is null)
        {
            return Task.CompletedTask;
        }

        var from = Profiles.IndexOf(item);
        var to = from + offset;
        return from < 0 || to < 0 || to >= Profiles.Count ? Task.CompletedTask : MoveToAsync(item, to);
    }

    public Task MoveToAsync(ProfileItem item, int to) => RunAsync(async () =>
    {
        ArgumentNullException.ThrowIfNull(item);
        var from = Profiles.IndexOf(item);
        if (from < 0 || to < 0 || to >= Profiles.Count || from == to)
        {
            return null;
        }

        // Служба не знает несохранённых подключений: пока они есть, порядок сохранить нечем, а перестановка
        // только на экране пропала бы при сохранении. Поэтому она не выполняется, пользователь видит почему.
        if (Profiles.Any(p => p.IsNew))
        {
            ShowMessage("Сохраните новое подключение, чтобы менять порядок: пока оно не сохранено, порядок сохранить нельзя.", isError: true);
            return null;
        }

        Profiles.Move(from, to);
        RenumberProfiles();
        Selected = item;

        try
        {
            await Service.CommandAsync(new SetProfileOrderRequest(Profiles.Select(p => p.Id).ToList()));
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            // Порядок на экране — порядок службы: после отказа список возвращается к сохранённому. Перечитываем
            // из службы (после таймаута она могла порядок и принять), а без связи — откатываем перестановку.
            try
            {
                await LoadAsync();
            }
            catch (Exception reload) when (reload is ServiceUnavailableException or ServiceCommandException)
            {
                if (Profiles.IndexOf(item) is var at && at >= 0 && from < Profiles.Count && at != from)
                {
                    Profiles.Move(at, from);
                    RenumberProfiles();
                }
            }

            throw;
        }

        return null;
    });

    internal void RenumberProfiles()
    {
        for (var i = 0; i < Profiles.Count; i++)
        {
            Profiles[i].Position = i + 1;
        }
    }

    /// <summary>
    /// Новое подключение. Первое (список получен от службы и пуст) сразу опорное: после сохранения на него переходит
    /// «Остальной интернет», и его можно подключать с главной. Остальные создаются выключенными; роль видна в форме.
    /// Созданный до первого ответа службы черновик повышается до опорного после загрузки (LoadCoreAsync).
    /// </summary>
    [RelayCommand]
    private void Add()
    {
        var role = Loaded && Profiles.Count == 0 ? ProfileRole.Primary : ProfileRole.Off;
        var item = ProfileItem.From(new ConnectionProfile { Name = UniqueName("Новое подключение"), Role = role });
        item.IsNew = true;
        item.IsDirty = true;
        Profiles.Add(item);
        RenumberProfiles();
        Selected = item;
        EditorFocusToken++;
    }

    /// <summary>
    /// «Добавить подключение» с главной: если несохранённое новое подключение уже есть, открывается оно (с фокусом
    /// в редакторе), а не создаётся ещё один пустой черновик. Список, ещё не полученный от службы, сначала
    /// дочитывается: иначе первое подключение не узнало бы, что оно первое, и создалось бы выключенным. Если
    /// перечитывание уже идёт, ждём его; если нет — начинаем своё. В настоящем окне переход на страницу может
    /// начать своё перечитывание позже (событие Navigated приходит после этого вызова), и тогда список прочитается
    /// дважды — это безвредно: черновики при перечитывании сохраняются. Без связи со службой черновик создаётся
    /// выключенным, а причина видна в подписи списка; первое удачное перечитывание сделает его опорным, если список
    /// пуст и роль не выбрана вручную.
    /// </summary>
    public async Task AddOrOpenDraftAsync()
    {
        if (!Loaded)
        {
            try
            {
                await (_loading is { IsCompleted: false } loading ? loading : LoadAsync());
            }
            catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
            {
                // Подпись списка уже говорит «Не удалось загрузить подключения».
            }
        }

        // Пока список читался, черновик мог появиться (кнопка «Добавить» на странице).
        if (Profiles.FirstOrDefault(p => p.IsNew) is { } draft)
        {
            Selected = draft;
            EditorFocusToken++;
            return;
        }

        Add();
    }

    [RelayCommand(CanExecute = nameof(CanEditSelected))]
    private void Copy()
    {
        if (Selected is null)
        {
            return;
        }

        var copy = ProfileItem.From(Selected.ToProfile() with { Id = Guid.NewGuid(), Name = UniqueName(Selected.Name + " (копия)"), Role = ProfileRole.Off });
        copy.IsNew = true;
        copy.IsDirty = true;
        Profiles.Add(copy);
        RenumberProfiles();
        Selected = copy;
        EditorFocusToken++;
    }

    [RelayCommand]
    private Task RevertAsync() => RunAsync(async () =>
    {
        if (Selected is not { } item || (!item.IsNew && !item.IsDirty)) { return null; }
        var edits = item.Edits;
        if (!await Main.Confirm("Отменить изменения?",
                $"Несохранённые настройки, пароль и ключ IPsec подключения «{item.Name}» будут удалены из формы. Сохранённые данные останутся в службе.", "Отменить изменения")) { return null; }
        // После подтверждения перечитываем службу; при ошибке черновик остаётся в форме.
        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        if (item.Edits != edits) { ShowMessage("В форме появились новые изменения. Повторите отмену, если хотите их убрать.", isError: true); return null; }
        var replacement = fresh.Profile(item.Id) is { } saved ? ProfileItem.From(saved) : null;
        var index = Profiles.IndexOf(item);
        if (index < 0) { return null; }
        item.PasswordDraft = "";
        item.Security.ClearSecrets();
        if (replacement is null) { Profiles.RemoveAt(index); }
        else { Profiles[index] = replacement; }
        if (Selected == item || Selected is null) { Selected = replacement ?? Profiles.FirstOrDefault(); }
        RenumberProfiles();
        return "Несохранённые изменения отменены.";
    });

    [RelayCommand(CanExecute = nameof(CanEditSelected))]
    private Task DeleteAsync() => RunAsync(async () =>
    {
        if (Selected is not { } item)
        {
            return null;
        }

        // Отметке "новый" одной верить нельзя: сохранение могло записать профиль и упасть на секрете или таймауте.
        // Поэтому сначала смотрим, есть ли профиль в службе; без связи со службой строка просто убирается.
        AppSettings? fresh = null;
        if (item.IsNew)
        {
            try
            {
                fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            }
            catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
            {
                // Служба недоступна, проверить нечем: убирается только строка.
            }

            if (fresh is null && item.SaveAttempted)
            {
                ShowMessage("Результат сохранения неизвестен. Восстановите связь со службой и повторите удаление.", isError: true);
                return null;
            }
            if (fresh?.Profile(item.Id) is null)
            {
                // В черновике что-то набрано (поля, пароль, ключ): молча его не теряем.
                if ((item.Edits > 0 || item.HasDraftCredentials)
                    && !await Main.Confirm("Удалить черновик?", $"Введённые в «{item.Name}» данные, включая пароль и ключи, будут потеряны.", "Удалить черновик"))
                {
                    return null;
                }

                if (!Profiles.Contains(item))
                {
                    return null;
                }

                Profiles.Remove(item);
                RenumberProfiles();
                Selected = Profiles.FirstOrDefault();
                return "Несохранённое подключение убрано.";
            }

            item.IsNew = false;
        }

        // Роль — сохранённая в службе, а не выбранная в форме: служба поднимает туннель по сохранённой.
        fresh ??= await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var turnOff = fresh.Profile(item.Id) is { Role: not ProfileRole.Off };
        IReadOnlyList<string> direct = [];
        if (fresh.Profile(item.Id) is { Role: not ProfileRole.Off } saved)
        {
            // Включённое подключение сначала выключается — тем же путём, что «Выключить совсем» на главной:
            // назначенное ему уходит на прямой выход, и об этом сказано в подтверждении.
            direct = ConnectionEdits.NewlyDirect(fresh, ConnectionEdits.SaveProfile(fresh, saved with { Role = ProfileRole.Off }));
            var consequence = direct.Count > 0 ? $" Напрямую, мимо VPN, пойдут: {string.Join(", ", direct)}." : "";
            if (!await Main.Confirm("Выключить и удалить подключение?",
                    $"«{saved.Name}» сейчас включено. Оно будет выключено и удалено вместе с сохранённым паролем.{consequence} Отменить удаление нельзя.",
                    "Выключить и удалить"))
            {
                return null;
            }
        }
        else if (!await Main.Confirm("Удалить подключение?", $"«{item.Name}» и его сохранённый пароль будут удалены. Отменить удаление нельзя.", "Удалить"))
        {
            return null;
        }

        // Пока окно подтверждения было открыто, настройки могли измениться (служба перенесла закрепление адаптера,
        // правка в другом окне): удаляем из свежих, иначе сохранение вернуло бы прочитанное до подтверждения.
        fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        if (fresh.Profile(item.Id) is { Role: not ProfileRole.Off } enabled)
        {
            var off = ConnectionEdits.SaveProfile(fresh, enabled with { Role = ProfileRole.Off });
            if (!turnOff || ConnectionEdits.NewlyDirect(fresh, off).Except(direct).Any())
            {
                ShowMessage("Настройки изменились, пока было открыто подтверждение: удалите подключение ещё раз.", isError: true);
                return null;
            }

            await Service.CommandAsync(new SaveSettingsRequest(off, SettingsSerializer.Revision(fresh)));
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (fresh.Profile(item.Id) is { Role: not ProfileRole.Off })
            {
                ShowMessage($"«{enabled.Name}» не удалось выключить: удалите подключение ещё раз.", isError: true);
                return null;
            }
        }

        if (fresh.Profile(item.Id) is not null)
        {
            await Service.CommandAsync(new SaveSettingsRequest(ConnectionEdits.RemoveProfile(fresh, item.Id), SettingsSerializer.Revision(fresh)));
        }

        // Профиль встроенного браузера для входа AnyConnect хранит cookie и вход организации: без подключения он не нужен.
        // Удаление каталога в тысячи файлов кэша — вне потока интерфейса, по очереди с другими операциями над профилями.
        await SignInProfileWork.RunAsync(profiles => profiles.Delete(item.Id));
        Profiles.Remove(item);
        Selected = null;
        await LoadAsync();
        return "Подключение удалено.";
    });

    [RelayCommand]
    private Task SaveAsync() => RunAsync(async () =>
    {
        if (Selected is not { } item)
        {
            return null;
        }

        // Пароль берётся вместе с профилем, до первого ожидания: пока идёт запрос, пользователь может выбрать
        // другой профиль и набрать его пароль в том же поле — он не должен уйти под этим профилем.
        var password = Password;
        // Профиль собирается из формы после ожидания ответа службы: если за это время изменили сервер, имя
        // пользователя или пароль, взятый выше пароль ушёл бы с новым сервером. Тогда сохранение не идёт.
        var startEdits = item.Edits;
        // Адрес проверяется так, как его сохранит профиль: без пробелов по краям (разбор адреса шлюза их не принимает).
        if (!VpnProtocols.TryParseServer(item.Server.Trim(), item.Security.Protocol, out _))
        {
            // Ошибка называет поле, а курсор переходит в него: баннер в шапке далеко от формы.
            ShowMessage(UiText.ServerFieldError(item.Security.Protocol, item.Server), isError: true);
            ServerFocusToken++;
            return null;
        }

        // Проверки входа до запроса к службе: ошибка видна сразу, а курсор — в поле с ошибкой.
        if (EditorProblem(item) is ({ } problem, var field))
        {
            ShowMessage(problem, isError: true);
            if (field == EditorField.UserName)
            {
                UserNameFocusToken++;
            }
            else
            {
                item.Security.DetailsExpanded = true;
            }

            return null;
        }

        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var security = item.Security;
        if (item.Edits != startEdits)
        {
            ShowMessage(EditedDuringSave, isError: true);
            return null;
        }

        var (updated, regrouped) = PrepareSave(item, fresh);

        if (ConnectionEdits.NewlyDirect(fresh, updated) is var direct && (direct.Count > 0 || regrouped.Count > 0))
        {
            if (!await Main.Confirm("Трафик пойдёт мимо VPN", RoutingChangeText(direct, regrouped), "Сохранить"))
            {
                return null;
            }

            // Пока окно подтверждения было открыто, настройки могли измениться (служба перенесла закрепление адаптера,
            // правка в другом окне): сохраняем поверх свежих, а не поверх прочитанных до подтверждения.
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (item.Edits != startEdits)
            {
                ShowMessage(EditedDuringSave, isError: true);
                return null;
            }

            var (current, currentRegrouped) = PrepareSave(item, fresh);

            if (ConnectionEdits.NewlyDirect(fresh, current).Except(direct).Any() || currentRegrouped.Except(regrouped).Any())
            {
                ShowMessage("Настройки изменились, пока было открыто подтверждение: сохраните подключение ещё раз.", isError: true);
                return null;
            }

            updated = current;
        }

        // Опорным становится другое подключение: прежнее молча стало бы дополнительным, основной адаптер выбирался бы
        // по настройке этого, а «Остальной интернет» (с ним DNS по умолчанию и защита при обрыве) мог бы перейти на
        // это. Первое подключение (опорного ещё нет) — без вопроса.
        // Подтверждённый текст (null — вопроса не было) сверяется и после следующих вопросов: опорное могли сменить в другом окне.
        var confirmedTakeover = PrimaryChangeText(fresh, updated, item.Id);
        if (confirmedTakeover is { } takeover)
        {
            if (!await Main.Confirm("Сменить опорное подключение?", takeover, "Сохранить"))
            {
                return null;
            }

            // Как выше: сохраняем поверх свежих настроек, и только если подтверждено то же самое.
            var confirmedDirect = ConnectionEdits.NewlyDirect(fresh, updated);
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (item.Edits != startEdits)
            {
                ShowMessage(EditedDuringSave, isError: true);
                return null;
            }

            var (current, currentRegrouped) = PrepareSave(item, fresh);
            if (PrimaryChangeText(fresh, current, item.Id) != takeover
                || ConnectionEdits.NewlyDirect(fresh, current).Except(confirmedDirect).Any() || currentRegrouped.Except(regrouped).Any())
            {
                ShowMessage("Настройки изменились, пока было открыто подтверждение: сохраните подключение ещё раз.", isError: true);
                return null;
            }

            updated = current;
        }

        ConnectionProfile? reuseCredentialsFrom = null;
        var target = updated.Profile(item.Id)!;
        var saved = fresh.Profile(item.Id);
        var passwordRebound = saved is not null && security.NeedsPassword && password.Length == 0 && ConnectionEdits.PasswordBindingChanged(saved, target);
        var keyRebound = saved is not null && security.NeedsPsk && !security.ClearPreSharedKey && security.PreSharedKey.Length == 0
            && ConnectionEdits.PreSharedKeyBindingChanged(saved, target);
        // Использовать можно только то, что у сохранённого профиля было: у SSTP нет ключа IPsec, у входа
        // по сертификату нет пароля. Иначе профиль сохранился бы без них, и каждый дозвон заканчивался бы ошибкой.
        if (keyRebound && !VpnProtocols.NeedsPreSharedKey(saved!))
        {
            ShowMessage("Изменены сервер или протокол, а сохранённого ключа IPsec у подключения нет: введите общий ключ IPsec.", isError: true);
            return null;
        }

        if (passwordRebound && !VpnProtocols.NeedsPassword(saved!.AuthMethod) && target.SavePassword)
        {
            ShowMessage("Изменены сервер, протокол, способ входа или имя пользователя, а сохранённого пароля у подключения нет: введите пароль.", isError: true);
            return null;
        }

        var reusePassword = passwordRebound && VpnProtocols.NeedsPassword(saved!.AuthMethod);
        if (saved is not null && (reusePassword || keyRebound))
        {
            var reused = (reusePassword, keyRebound) switch
            {
                (true, true) => "сохранённый пароль и ключ IPsec",
                (true, false) => "сохранённый пароль",
                _ => "сохранённый ключ IPsec",
            };
            var confirmedDirect = ConnectionEdits.NewlyDirect(fresh, updated);
            if (!await Main.Confirm("Использовать прежние данные входа?",
                    $"Меняются сервер или параметры входа подключения «{item.Name}».\nБыло: {saved.Server}, {saved.UserName}\nБудет: {target.Server}, {target.UserName}\nИспользовать {reused} с новыми параметрами? Если нужны другие, отмените сохранение и заполните поля.", "Использовать и сохранить")) { return null; }
            fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (item.Edits != startEdits || fresh.Profile(item.Id) is not { } current || ConnectionEdits.PasswordBindingChanged(saved, current))
            { ShowMessage(EditedDuringSave, isError: true); return null; }
            (updated, var reusedRegrouped) = PrepareSave(item, fresh);
            if (ConnectionEdits.NewlyDirect(fresh, updated).Except(confirmedDirect).Any() || reusedRegrouped.Except(regrouped).Any())
            { ShowMessage("Маршрутизация изменилась: проверьте поля и сохраните ещё раз.", isError: true); return null; }
            // Смена опорного — та же, что подтверждена (или её по-прежнему нет): иначе прежнее опорное молча стало бы
            // дополнительным, а «Остальной интернет» мог бы перейти без вопроса.
            if (PrimaryChangeText(fresh, updated, item.Id) != confirmedTakeover)
            {
                ShowMessage("Настройки изменились, пока было открыто подтверждение: сохраните подключение ещё раз.", isError: true);
                return null;
            }
            // Служба сверяет эту привязку с актуальной: чужие изменения не перенесут другой пароль.
            reuseCredentialsFrom = saved;
        }

        // Правки, сделанные после сборки запроса, в него не попали: профиль остаётся помеченным изменённым.
        var edits = item.Edits;
        var preSharedKey = security.PreSharedKey;
        var clearPreSharedKey = security.ClearPreSharedKey;
        var sshKey = security.IsSsh ? security.PendingSshKey : null;
        IpcResponse response;
        var sentPassword = security.NeedsPassword && password.Length > 0 ? password : null;
        var sentKey = security.NeedsPsk ? clearPreSharedKey ? "" : preSharedKey.Length > 0 ? preSharedKey : null : null;
        try
        {
            item.SaveAttempted = true;
            response = await Service.CommandAsync(new SaveConnectionRequest(
                updated,
                item.Id,
                sentPassword,
                sentKey,
                reuseCredentialsFrom,
                sshKey, SettingsSerializer.Revision(fresh)));
        }
        catch (Exception ex)
        {
            // Служба записывает настройки раньше секрета: отказ при записи пароля или ключа и таймаут ответа не
            // значат, что профиля в службе нет. Без перечитывания «Удалить» убрал бы только строку нового профиля,
            // а повтор «Сохранить» упёрся бы в ложное «Параметры входа изменились в другом окне». Черновики
            // (пароль, ключи) остаются в форме.
            var withCredentials = sentPassword is not null || sentKey is not null || sshKey is not null;
            if (await RebaseAfterFailedSaveAsync(item, updated.Profile(item.Id)!) && withCredentials
                && ex is ServiceCommandException or ServiceUnavailableException)
            {
                throw new ServiceCommandException(ex.Message.TrimEnd() + " " + SettingsSavedCredentialsNot, (ex as ServiceCommandException)?.ErrorCode);
            }

            throw;
        }

        var clean = edits == item.Edits;
        // Сохранение подтверждено: набранное до запроса больше не черновик. Отправленное ушло в службу, а
        // ненужное сохранённому профилю (пароль при входе по сертификату, ключ IPsec вне L2TP/PSK) отброшено,
        // иначе профиль навсегда остался бы "Не сохранено". Набранное во время запроса остаётся.
        if (item.PasswordDraft == password)
        {
            item.PasswordDraft = "";
            if (ReferenceEquals(Selected, item)) { OnPropertyChanged(nameof(Password)); }
        }

        if (security.PreSharedKey == preSharedKey)
        {
            security.PreSharedKey = "";
        }

        if (security.ClearPreSharedKey == clearPreSharedKey)
        {
            security.ClearPreSharedKey = false;
        }

        security.SshKeySaved(sshKey);
        item.IsNew = false;
        if (clean && item.PasswordDraft.Length == 0 && security.PreSharedKey.Length == 0 && !security.ClearPreSharedKey
            && security.PendingSshKey is null)
        {
            item.IsDirty = false;
        }

        // Замечания разбираются вне перехвата отправки и после того, как форма приняла подтверждённое сохранение:
        // неразбираемый ответ (служба другой версии) — это «версии не совпадают», а не неудачное сохранение, после
        // которого форма перечитывалась бы и ложно сообщала, что данные входа не сохранены.
        List<string> warnings;
        try
        {
            warnings = Service.ResultOf<List<string>>(response) ?? [];
        }
        catch (ServiceUnavailableException ex)
        {
            // Сохранение служба подтвердила (вместе с паролем и ключами): пользователь узнаёт, что оно состоялось, а
            // список перечитывается, как после обычного сохранения. Неудачное перечитывание не заслоняет главного.
            try { await LoadAsync(); }
            catch (Exception reload) when (reload is ServiceUnavailableException or ServiceCommandException) { }

            throw new ServiceUnavailableException(SavedReplyUnreadable + " " + ex.Message, ex, ex.Reason);
        }

        await LoadAsync();
        return warnings.Count == 0 ? "Подключение сохранено." : "Подключение сохранено. " + string.Join(" ", warnings);
    });

    /// <summary>Начало сообщения, когда сохранение подтверждено, а остальной ответ службы не разобрался.</summary>
    internal const string SavedReplyUnreadable = "Подключение сохранено вместе с введёнными данными входа; замечания службы не показаны.";

    internal const string SettingsSavedCredentialsNot = "Настройки сохранены, данные входа — нет: нажмите «Сохранить» ещё раз.";

    /// <summary>
    /// После неудачного сохранения перечитывает службу. Профиль в ней есть — отметка «новый» снимается. Если его
    /// параметры входа (<see cref="VpnProtocols.ConnectionKey"/>) уже те, что отправлены, настройки записаны, а не
    /// записался только секрет: основа формы переносится на сохранённый профиль, черновики пароля и ключей остаются.
    /// Возвращает true в этом случае. Без связи со службой — false: отметку «новый» проверит удаление.
    /// </summary>
    private async Task<bool> RebaseAfterFailedSaveAsync(ProfileItem item, ConnectionProfile sent)
    {
        try
        {
            var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
            if (fresh.Profile(item.Id) is not { } saved)
            {
                return false;
            }

            item.IsNew = false;
            if (VpnProtocols.ConnectionKey(saved) != VpnProtocols.ConnectionKey(sent))
            {
                return false;
            }

            item.Rebase(saved);
            // Основа формы теперь — сохранённая роль, а «Остальной интернет» мог уже перейти: пояснение о нём
            // пересчитывается сразу, а не при следующей правке.
            _defaultFollowsNewPrimary = fresh.DefaultFollowsNewPrimary();
            OnPropertyChanged(nameof(ShowDefaultTakeoverHint));
            return true;
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            // Пользователь увидит исходную ошибку сохранения, а не ошибку перечитывания.
            return false;
        }
    }

    /// <summary>Текст подтверждения: что уйдёт мимо VPN и из каких групп выйдет подключение.</summary>
    internal static string RoutingChangeText(IReadOnlyList<string> direct, IReadOnlyList<string> regrouped)
    {
        ArgumentNullException.ThrowIfNull(direct);
        ArgumentNullException.ThrowIfNull(regrouped);
        var parts = new List<string>();
        if (direct.Count > 0)
        {
            parts.Add($"После сохранения напрямую, без VPN, пойдут: {string.Join(", ", direct)}.");
        }

        if (regrouped.Count > 0)
        {
            parts.Add((direct.Count > 0 ? "Кроме того: " : "После сохранения: ") + string.Join("; ", regrouped) + ".");
        }

        parts.Add("Сохранить?");
        return string.Join(" ", parts);
    }

    /// <summary>
    /// Текст подтверждения смены опорного: какое подключение станет опорным, какое — дополнительным, что от этого
    /// меняется на деле и куда перейдут «Остальной интернет» и RU-база, если их цель меняется. DNS по умолчанию и
    /// защита при обрыве следуют за «Остальным интернетом», а не за ролью (служба: DnsAnchor, IsOutage): о них
    /// сказано только вместе с ним. Сама роль задаёт основной сетевой адаптер (служба берёт настройку «Сетевой
    /// адаптер» опорного) — о нём сказано, когда настройки двух подключений различаются. null — опорным подключение
    /// не становится или опорного до сохранения не было (первое подключение): спрашивать не о чем.
    /// </summary>
    /// <param name="before">Настройки службы до сохранения.</param>
    /// <param name="after">Настройки, которые будут сохранены.</param>
    /// <param name="profileId">Сохраняемое подключение.</param>
    internal static string? PrimaryChangeText(AppSettings before, AppSettings after, Guid profileId)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);
        if (before.PrimaryProfile is not { } primary || primary.Id == profileId || after.Profile(profileId) is not { Role: ProfileRole.Primary } promoted)
        {
            return null;
        }

        var lines = new List<string> { $"«{promoted.Name}» станет опорным подключением, «{primary.Name}» — дополнительным." };
        if (AdapterChoice(promoted) != AdapterChoice(primary))
        {
            lines.Add($"Основной сетевой адаптер будет выбираться по настройке «{promoted.Name}»: "
                + (promoted.PrimaryAdapter == AdapterSelection.Pinned ? "закреплённый адаптер." : "автоматически."));
        }

        foreach (var (where, was, will) in new[]
        {
            ("«Остальной интернет»", before.DefaultTarget, after.DefaultTarget),
            ("«Россия (RU-база)»", before.GeoTarget, after.GeoTarget),
        })
        {
            if (was != will)
            {
                lines.Add($"{where}: сейчас {TargetText(before, was)}, будет {TargetText(after, will)}.");
            }
        }

        if (before.DefaultTarget == after.DefaultTarget)
        {
            lines.Add("«Остальной интернет», DNS по умолчанию и защита при обрыве не меняются.");
        }
        else if (after.DefaultTarget == RouteTarget.Tunnel(promoted.Id))
        {
            lines.Add($"Вместе с ним на «{promoted.Name}» перейдут DNS по умолчанию и защита при обрыве.");
        }

        return string.Join("\n", lines);
    }

    /// <summary>Чем опорное подключение задаёт основной адаптер службы: автоматически или закреплённым.</summary>
    private static (AdapterSelection Mode, Guid? Pinned, bool Fallback) AdapterChoice(ConnectionProfile profile) =>
        profile.PrimaryAdapter == AdapterSelection.Pinned
            ? (AdapterSelection.Pinned, profile.PinnedInterfaceGuid, profile.AllowFallbackWhenPinnedMissing)
            : (profile.PrimaryAdapter, null, false);

    private static string TargetText(AppSettings settings, RouteTarget target) => target.Kind switch
    {
        TargetKind.Direct => "напрямую",
        TargetKind.Block => "блокируется",
        _ => settings.TargetName(target),
    };

    /// <summary>
    /// Проверка формы перед отправкой: способ входа подходит протоколу, имя пользователя, домен и параметры EAP
    /// заданы. Поле — куда перевести курсор: имя пользователя или блок безопасности.
    /// </summary>
    internal static (string? Error, EditorField Field) EditorProblem(ProfileItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var security = item.Security;
        if (VpnProtocols.UnsupportedAuthText(security.Protocol, security.AuthMethod) is { } unsupported)
        {
            return (unsupported, EditorField.Security);
        }

        var profile = item.ToProfile();
        if (VpnProtocols.ValidateAuthentication(profile, true, true, requireClientCertificate: profile.Role != ProfileRole.Off) is [var error, ..])
        {
            return (error, error.StartsWith("Имя пользователя", StringComparison.Ordinal) ? EditorField.UserName : EditorField.Security);
        }

        return security.NeedsPassword && string.IsNullOrWhiteSpace(item.UserName)
            ? ("Имя пользователя: введите имя для входа в VPN.", EditorField.UserName)
            : (null, EditorField.None);
    }

    private const string EditedDuringSave ="Подключение изменено, пока шло сохранение: проверьте поля и сохраните ещё раз.";

    /// <summary>
    /// Настройки с профилем из формы поверх <paramref name="fresh"/>.
    /// Основа профиля - свежий профиль службы: изменённая форма хранит снимок, сделанный до правок в других местах.
    /// </summary>
    private static (AppSettings Settings, IReadOnlyList<string> Regrouped) PrepareSave(ProfileItem item, AppSettings fresh)
    {
        if (!item.IsNew && fresh.Profile(item.Id) is null)
        {
            throw new ServiceCommandException("Подключение удалено из другого окна. Можно скопировать черновик как новое подключение.");
        }
        if (fresh.Profile(item.Id) is { } current && item.HasDraftCredentials && item.BindingChanged(current))
        {
            throw new ServiceCommandException("Параметры входа изменились в другом окне. Перечитайте подключение перед отправкой новых данных входа.");
        }
        var profile = item.ToProfile(fresh.Profile(item.Id));
        // Профиль стал AnyConnect или «VPN поверх SSH»: то, что такой профиль нести не может, уходит с него (на прямой
        // выход, из групп), и подтверждение «Трафик пойдёт мимо VPN» перечисляет это до сохранения.
        var updated = ConnectionEdits.FitProtocol(ConnectionEdits.SaveProfile(fresh, profile), profile.Id, out var regrouped);
        return (updated, regrouped);
    }

    /// <summary>Проверка профиля: при снятой защите — пробный дозвон (до минуты), при подключении — отчёт по сеансу.</summary>
    [RelayCommand]
    private Task TestAsync() => RunAsync(async () =>
    {
        if (Selected is not { } item)
        {
            return null;
        }

        if (item.IsNew || item.IsDirty)
        {
            // Служба проверяет сохранённую версию профиля: несохранённые правки в проверку не попадут.
            ShowMessage("Сначала сохраните подключение: проверяется сохранённая версия.", isError: true);
            return null;
        }

        if (item.TestRunning)
        {
            return null;
        }

        // Пробный дозвон идёт до минуты: рядом с кнопкой видно, что он идёт, а итог остаётся у подключения
        // до следующей проверки или правки его полей. Отменить проверку нельзя — её ведёт служба.
        item.TestFailed = false;
        item.TestText = $"Пробное подключение к «{item.Name}»… Может занять до минуты.";
        item.TestRunning = true;
        try
        {
            var result = await Service.RequestAsync<ProfileTestDto>(new TestProfileRequest(item.Id));
            item.TestText = result.Text;
            item.TestFailed = !result.Success;
        }
        catch (Exception ex) when (ex is ServiceUnavailableException or ServiceCommandException)
        {
            item.TestText = "Проверка не выполнена: " + ex.Message;
            item.TestFailed = true;
        }
        finally
        {
            item.TestRunning = false;
        }

        return null;
    });

    [RelayCommand(CanExecute = nameof(CanExport))]
    private Task ExportAsync() => RunAsync(async () =>
    {
        var dialog = new SaveFileDialog { FileName = "подключения.json", Filter = "JSON|*.json" };
        if (dialog.ShowDialog() != true)
        {
            return null;
        }

        // Пароли хранит только служба (DPAPI): в файл экспорта они не попадают.
        var settings = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var export = ConnectionEdits.PrepareExport(settings.Profiles);
        await WriteUserFileAsync(dialog.FileName, JsonSerializer.Serialize(export, JsonDefaults.Options));
        return "Подключения экспортированы без паролей.";
    });

    [RelayCommand]
    private Task ImportWireGuardAsync() => RunAsync(async () =>
    {
        var dialog = new OpenFileDialog { Filter = "WireGuard|*.conf" };
        if (dialog.ShowDialog() != true) return null;
        ConnectionProfile profile;
        string key;
        try
        {
            using var reader = File.OpenText(dialog.FileName);
            var buffer = new char[WireGuardSettings.MaxLength + 1];
            try
            {
                var length = await reader.ReadBlockAsync(buffer.AsMemory());
                profile = WireGuardSettings.Import(new string(buffer, 0, length), UniqueName("WireGuard"), out key);
            }
            finally { Array.Clear(buffer); }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            throw new UserFacingException(ex is InvalidDataException ? ex.Message : UiText.FileError(ex, dialog.FileName), ex);
        }
        var wg = profile.WireGuard!;
        var dns = string.IsNullOrEmpty(wg.Dns) ? "из настроек SplitVpn" : wg.Dns;
        if (!await Main.Confirm("Импортировать WireGuard?",
            $"Сервер {profile.Server}\nАдрес {wg.Address}\nDNS {dns}\nКлюч сервера {wg.PublicKey}\n\nЗакрытый ключ будет сохранён в хранилище службы. Подключение останется выключенным.", "Импортировать"))
            return null;
        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var updated = fresh with { Profiles = [.. fresh.Profiles, profile] };
        await Service.CommandAsync(new SaveConnectionRequest(updated, profile.Id, null, null,
            SshPrivateKey: key, ExpectedRevision: SettingsSerializer.Revision(fresh)));
        await LoadAsync();
        Selected = Profiles.FirstOrDefault(p => p.Id == profile.Id) ?? Selected;
        return "WireGuard импортирован. Выберите роль подключения и сохраните изменения.";
    });

    [RelayCommand]
    private Task ImportAsync() => RunAsync(async () =>
    {
        var dialog = new OpenFileDialog { Filter = "JSON|*.json" };
        if (dialog.ShowDialog() != true)
        {
            return null;
        }

        long length;
        try
        {
            length = new FileInfo(dialog.FileName).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new UserFacingException(UiText.FileError(ex, dialog.FileName), ex);
        }

        if (length > ConnectionEdits.MaxImportBytes)
        {
            throw new FormatException("Файл слишком большой для списка подключений (больше 1 МБ).");
        }

        List<ConnectionProfile?> parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<List<ConnectionProfile?>>(await ReadUserFileAsync(dialog.FileName), JsonDefaults.Options) ?? [];
        }
        catch (JsonException)
        {
            throw new FormatException("Файл не похож на экспорт подключений «Раздельного VPN»: ожидается список подключений в JSON.");
        }

        var fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var added = ConnectionEdits.PrepareImport(fresh.Profiles.Select(p => p.Name), parsed);
        if (added.Count == 0)
        {
            ShowMessage("В файле нет подключений.", isError: true);
            return null;
        }

        if (!await Main.Confirm("Импортировать подключения?", ImportConfirmation(added), "Импортировать"))
        {
            return null;
        }

        // Пока окно подтверждения было открыто, настройки могли измениться (служба, другое окно): добавляем к свежим.
        // Названия подбираются заново по свежему списку; если они разошлись с показанными в подтверждении, импорт не выполняется.
        fresh = await Service.RequestAsync<AppSettings>(new GetSettingsRequest());
        var current = ConnectionEdits.PrepareImport(fresh.Profiles.Select(p => p.Name), parsed);
        if (!current.Select(p => p.Name).SequenceEqual(added.Select(p => p.Name), StringComparer.Ordinal))
        {
            ShowMessage("Список подключений изменился, пока было открыто подтверждение: импортируйте файл ещё раз.", isError: true);
            return null;
        }

        await Service.CommandAsync(new SaveSettingsRequest(fresh with { Profiles = [.. fresh.Profiles, .. current] }, SettingsSerializer.Revision(fresh)));
        await LoadAsync();
        return "Подключения импортированы выключенными. Введите пароли и включите нужные.";
    });

    /// <summary>
    /// Подтверждение импорта: что добавится и чему из файла придётся доверять — имена сервера EAP и доверенные
    /// корневые CA. Клиентские сертификаты из файла не переносятся: их выбирают в «Подключениях».
    /// </summary>
    internal static string ImportConfirmation(IReadOnlyList<ConnectionProfile> added)
    {
        ArgumentNullException.ThrowIfNull(added);
        var text = $"Будут добавлены выключенными: {string.Join(", ", added.Select(p => "«" + p.Name + "»"))}. Пароли и ключи нужно ввести заново, "
            + "клиентский сертификат — выбрать в «Подключениях».";
        var trust = added
            .Where(p => p.Eap.TrustedRootThumbprints.Count > 0 || p.Eap.ServerNames.Trim().Length > 0)
            .Select(p => $"«{p.Name}»: имена сервера EAP — {(p.Eap.ServerNames.Trim() is { Length: > 0 } names ? names : "не заданы")}; доверенные корневые CA — "
                + (p.Eap.TrustedRootThumbprints.Count > 0 ? string.Join(", ", p.Eap.TrustedRootThumbprints.Select(ShortThumbprint)) : "не заданы"))
            .ToList();
        return trust.Count == 0
            ? text
            : text + "\nФайл задаёт, каким серверам доверять, — импортируйте только файл из надёжного источника.\n" + string.Join("\n", trust);
    }

    private static string ShortThumbprint(string thumbprint)
    {
        var clean = VpnProtocols.NormalizeThumbprint(thumbprint ?? "");
        return clean.Length > 8 ? clean[..8] + "…" : clean;
    }

    private string UniqueName(string name) =>
        ConnectionEdits.UniqueName(Profiles.Select(p => p.Name).ToHashSet(StringComparer.OrdinalIgnoreCase), name);
}

/// <summary>Редактируемая копия профиля.</summary>
public sealed partial class ProfileItem : ObservableObject
{
    public ConnectionSecurityViewModel Security { get; } = new();
    private ConnectionProfile _source = new();

    public Guid Id => _source.Id;
    internal bool SaveAttempted { get; set; }
    internal bool HasDraftCredentials => PasswordDraft.Length > 0 || Security.PreSharedKey.Length > 0 || Security.PendingSshKey is not null || Security.ClearPreSharedKey;
    internal bool BindingChanged(ConnectionProfile current) => VpnProtocols.ConnectionKey(_source) != VpnProtocols.ConnectionKey(current);

    /// <summary>
    /// Основа формы — сохранённый профиль: настройки записались, а секрет нет. Поля и черновики (пароль, ключи)
    /// не трогаются, иначе повтор «Сохранить» потерял бы набранное.
    /// </summary>
    internal void Rebase(ConnectionProfile saved) => _source = saved ?? throw new ArgumentNullException(nameof(saved));

    /// <summary>Профиль ещё не сохранён в службе.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditorTitle))]
    [NotifyPropertyChangedFor(nameof(PasswordHint))]
    private bool _isNew;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PasswordHint))]
    private string _passwordDraft = "";

    public string EditorTitle => IsNew ? "Новое подключение" : "Параметры подключения";
    public string PasswordHint => PasswordDraft.Length > 0
        ? "Пароль введён. Он сохранится вместе с настройками; переключение между подключениями его не сотрёт."
        : IsNew ? "Введите пароль для входа в VPN."
        : "Оставьте поле пустым, чтобы использовать прежний пароль. Для замены введите новый.";

    /// <summary>В форме есть несохранённые правки.</summary>
    [ObservableProperty]
    private bool _isDirty;

    /// <summary>
    /// Туннель положен пользователем «сейчас». Приходит из статуса службы, а не из формы: правкой
    /// профиля не является и <see cref="IsDirty"/> ставить не должен — см. список исключений в OnEdited.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ToggleName))]
    [NotifyPropertyChangedFor(nameof(ToggleSymbol))]
    private bool _paused;

    /// <summary>Туннель сейчас поднят службой: пока нет, переключать нечего.</summary>
    [ObservableProperty]
    private bool _canToggle;

    /// <summary>Номер в списке: он же очерёдность подъёма. Меняется перестановкой, а не правкой профиля.</summary>
    [ObservableProperty]
    private int _position;

    /// <summary>Идёт пробное подключение («Проверить»): рядом с кнопкой — индикатор ожидания.</summary>
    [ObservableProperty]
    private bool _testRunning;

    /// <summary>Ход или итог проверки; виден у подключения до следующей проверки или правки его полей. null — нет.</summary>
    [ObservableProperty]
    private string? _testText;

    /// <summary>Проверка не удалась: итог показывается как ошибка.</summary>
    [ObservableProperty]
    private bool _testFailed;

    public string ToggleName => (Paused ? "Включить " : "Отключить ") + Name;

    /// <summary>Значок показывает, что произойдёт по нажатию.</summary>
    public SymbolRegular ToggleSymbol => Paused ? SymbolRegular.PlugDisconnected24 : SymbolRegular.PlugConnected24;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RoleText))]
    private ProfileRole _role;

    public string RoleText => ConnectionsViewModel.Roles.First(r => r.Value == Role).Text;

    /// <summary>Роли, допустимые для протокола: AnyConnect не бывает опорным.</summary>
    public IReadOnlyList<ChoiceItem<ProfileRole>> RoleChoices => Security.IsAnyConnect
        ? ConnectionsViewModel.Roles.Where(r => r.Value != ProfileRole.Primary).ToList()
        : ConnectionsViewModel.Roles;

    public string UserNameLabel => Security.IsAnyConnect ? "Имя пользователя (необязательно — подставится в форму шлюза)"
        : Security.IsSsh ? "Имя пользователя на сервере SSH" : "Имя пользователя";

    /// <summary>Закрепление адаптера относится к RAS: у AnyConnect соединение со шлюзом идёт по общим правилам.</summary>
    public bool ShowPinnedAdapter => PinAdapter && Security.IsRas;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ToggleName))]
    private string _name = "";

    [ObservableProperty]
    private string _server = "";

    [ObservableProperty]
    private string _userName = "";

    [ObservableProperty]
    private bool _savePassword = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowPinnedAdapter))]
    private bool _pinAdapter;

    [ObservableProperty]
    private Guid? _pinnedInterfaceGuid;

    [ObservableProperty]
    private bool _allowFallback;

    /// <summary>Имя элемента списка для экранного диктора: номер задаёт очерёдность подъёма.</summary>
    public override string ToString() => $"{Position}. {Name}, {RoleText}" + (Paused ? ", отключено вами" : "");

    public static ProfileItem From(ConnectionProfile profile)
    {
        var item = new ProfileItem
        {
            _source = profile,
            Role = profile.Role,
            Name = profile.Name,
            Server = profile.Server,
            UserName = profile.UserName,
            SavePassword = profile.SavePassword,
            PinAdapter = profile.PrimaryAdapter == AdapterSelection.Pinned,
            PinnedInterfaceGuid = profile.PinnedInterfaceGuid,
            AllowFallback = profile.AllowFallbackWhenPinnedMissing,
        };
        item.Security.Load(profile);
        item.PropertyChanged += item.OnEdited;
        item.Security.PropertyChanged += item.OnEdited;
        return item;
    }

    private void OnEdited(object? sender, PropertyChangedEventArgs e)
    {
        if (sender == Security && e.PropertyName is nameof(ConnectionSecurityViewModel.IsAnyConnect) or nameof(ConnectionSecurityViewModel.IsSsh))
        {
            OnPropertyChanged(nameof(RoleChoices));
            OnPropertyChanged(nameof(UserNameLabel));
            OnPropertyChanged(nameof(ShowPinnedAdapter));
            // AnyConnect не бывает опорным: роль понижается сама и возвращается, когда протокол снова допускает
            // опорное, — если пользователь сам роль за это время не менял.
            if (Security.IsAnyConnect && Role == ProfileRole.Primary)
            {
                SetRoleAutomatically(ProfileRole.Secondary);
                _roleLoweredForProtocol = true;
            }
            else if (!Security.IsAnyConnect && _roleLoweredForProtocol)
            {
                _roleLoweredForProtocol = false;
                if (Role == ProfileRole.Secondary)
                {
                    SetRoleAutomatically(ProfileRole.Primary);
                }
            }
        }
        else if (e.PropertyName == nameof(Role) && !_settingRole)
        {
            _roleLoweredForProtocol = false;
            _roleChosenByUser = true;
        }

        // Свойства из статуса службы и позиция в списке — не правка профиля: пометив их изменёнными,
        // опрос раз в полторы секунды навсегда закрыл бы обновление списка из службы.
        if (e.PropertyName is not (nameof(IsDirty) or nameof(IsNew) or nameof(EditorTitle) or nameof(PasswordHint) or nameof(RoleText) or nameof(RoleChoices) or nameof(UserNameLabel) or nameof(ShowPinnedAdapter)
            or nameof(Paused) or nameof(CanToggle) or nameof(Position) or nameof(ToggleName) or nameof(ToggleSymbol)
            or nameof(TestRunning) or nameof(TestText) or nameof(TestFailed)
            or nameof(ConnectionSecurityViewModel.DetailsExpanded)
            // Пояснение к выбору файла ключа SSH (в том числе «файл не прочитан») — не правка: выбранный ключ отмечает
            // правку сам (PendingSshKey).
            or nameof(ConnectionSecurityViewModel.SshKeyStatus)))
        {
            NoteEdit();
        }
    }

    /// <summary>Роль опорного понижена сменой протокола на AnyConnect, а не пользователем.</summary>
    private bool _roleLoweredForProtocol;

    private bool _settingRole;

    /// <summary>Роль выбрал сам пользователь: автоматически она больше не меняется (кроме понижения для AnyConnect).</summary>
    private bool _roleChosenByUser;

    /// <summary>Роль сохранённого профиля, с которой открыта форма (у нового — роль, с которой он создан).</summary>
    internal ProfileRole SavedRole => _source.Role;

    private void SetRoleAutomatically(ProfileRole role)
    {
        _settingRole = true;
        try { Role = role; }
        finally { _settingRole = false; }
    }

    /// <summary>
    /// Черновик, созданный выключенным, пока список ещё читался, оказался первым подключением: он становится опорным,
    /// как созданный после загрузки. Роль, выбранная пользователем, не трогается. AnyConnect опорным не бывает: он
    /// становится дополнительным и вернётся к опорному, если протокол сменят (как при понижении из-за протокола).
    /// </summary>
    internal void PromoteAsFirstConnection()
    {
        if (_roleChosenByUser || Role != ProfileRole.Off)
        {
            return;
        }

        if (Security.IsAnyConnect)
        {
            SetRoleAutomatically(ProfileRole.Secondary);
            _roleLoweredForProtocol = true;
        }
        else
        {
            SetRoleAutomatically(ProfileRole.Primary);
        }
    }

    /// <summary>
    /// Список адаптеров меняется под открытой формой (сменилась сеть, отмечен доверенный адаптер): список выбора
    /// теряет выбранный адаптер и записывает в профиль пустое значение. Это не правка пользователя: значение,
    /// счётчик правок и отметка «не сохранено» возвращаются как были.
    /// </summary>
    public void PreserveAdapterChoice(Action change)
    {
        ArgumentNullException.ThrowIfNull(change);
        var pinned = PinnedInterfaceGuid;
        var dirty = IsDirty;
        var edits = Edits;
        change();
        PinnedInterfaceGuid = pinned;
        Edits = edits;
        IsDirty = dirty;
    }

    /// <summary>Счётчик правок: сохранение снимает <see cref="IsDirty"/>, только если за время запроса правок не было.</summary>
    public int Edits { get; private set; }

    public void NoteEdit()
    {
        Edits++;
        IsDirty = true;
        // Итог проверки относился к прежним полям.
        if (!TestRunning && TestText is not null)
        {
            TestText = null;
            TestFailed = false;
        }
    }

    /// <summary>
    /// Профиль из полей формы. Основа — <paramref name="basis"/> (свежий профиль из службы): поля, которых
    /// в форме нет (цель сетей шлюза, повторы и прочие), берутся из неё, а не из снимка на момент загрузки.
    /// </summary>
    public ConnectionProfile ToProfile(ConnectionProfile? basis = null)
    {
        var fresh = basis ?? _source;
        // Адаптер сравнивается с тем, с которым открыта форма, а не со свежим: служба могла перенести закрепление
        // на новый идентификатор, пока форма была открыта, и прежний идентификатор не должен его отменить.
        var (pinned, description) = ConnectionEdits.MergePinnedAdapter(_source, fresh, PinnedInterfaceGuid);
        var clearPin = (!PinAdapter && _source.PrimaryAdapter == AdapterSelection.Pinned) || (Security.Protocol != _source.Protocol && !ShowPinnedAdapter);
        return Security.Apply(fresh with
        {
            Name = Name.Trim() == _source.Name ? fresh.Name : Name.Trim(),
            Role = Role == _source.Role ? fresh.Role : Role,
            Server = Server.Trim() == _source.Server ? fresh.Server : Server.Trim(),
            UserName = UserName.Trim() == _source.UserName ? fresh.UserName : UserName.Trim(),
            SavePassword = SavePassword == _source.SavePassword ? fresh.SavePassword : SavePassword,
            PrimaryAdapter = (PinAdapter == (_source.PrimaryAdapter == AdapterSelection.Pinned) && Security.Protocol == _source.Protocol) ? fresh.PrimaryAdapter : ShowPinnedAdapter ? AdapterSelection.Pinned : AdapterSelection.Auto,
            PinnedInterfaceGuid = clearPin ? null : pinned,
            PinnedAdapterDescription = clearPin ? null : description,
            AllowFallbackWhenPinnedMissing = AllowFallback == _source.AllowFallbackWhenPinnedMissing ? fresh.AllowFallbackWhenPinnedMissing : AllowFallback,
        }, _source);
    }
}
