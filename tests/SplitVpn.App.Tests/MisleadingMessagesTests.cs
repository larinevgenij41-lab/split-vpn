using System.Windows.Threading;
using SplitVpn.App.Services;
using SplitVpn.App.ViewModels;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;

namespace SplitVpn.App.Tests;

/// <summary>
/// Сообщения, по которым пользователь принимает решение: уход трафика мимо VPN при сохранении доски, причина
/// блокировки трафика и последствия кнопки «Отключить».
/// </summary>
public sealed class MisleadingMessagesTests
{
    private static readonly ConnectionProfile Main1 = new() { Name = "Основное", Server = "vpn.example", UserName = "user", Role = ProfileRole.Primary };

    private static AppSettings ThroughVpn => new()
    {
        Profiles = [Main1],
        DefaultTarget = RouteTarget.Tunnel(Main1.Id),
        Rules = [new UserRuleSetting { Cidr = "192.0.2.0/24", Target = RouteTarget.Tunnel(Main1.Id) }],
    };

    // ---------- Доска: трафик уходит мимо VPN ----------

    /// <summary>Отказ: служба ничего не получила, а перенос и остальные правки доски на месте и не сохранены.</summary>
    [Fact]
    public Task DefaultToDirect_Refused_KeepsBoardEdits() => WithBoardAsync(ThroughVpn, async (store, main, page) =>
    {
        Move(page, CardKind.Default, RouteTarget.Direct);
        Add(page, RouteTarget.Blocked, "198.51.100.0/24");
        var asked = new List<string>();
        main.Confirm = (title, text, action) => { asked.Add($"{title}|{text}|{action}"); return Task.FromResult(false); };

        await page.SaveCommand.ExecuteAsync(null);

        Assert.Equal("Трафик пойдёт мимо VPN|После сохранения напрямую, без VPN, пойдут: «Остальной интернет». Сохранить?|Сохранить", Assert.Single(asked));
        Assert.Empty(store.Saved);
        Assert.True(page.Dirty);
        Assert.True(page.SaveCommand.CanExecute(null));
        Assert.True(page.ReloadCommand.CanExecute(null));
        Assert.Contains(Cards(page, RouteTarget.Direct), c => c.Kind == CardKind.Default);
        Assert.Contains(Cards(page, RouteTarget.Blocked), c => c.Title == "198.51.100.0/24");
    });

    [Fact]
    public Task DefaultToDirect_Confirmed_IsSavedOnce() => WithBoardAsync(ThroughVpn, async (store, main, page) =>
    {
        Move(page, CardKind.Default, RouteTarget.Direct);
        main.Confirm = (_, _, _) => Task.FromResult(true);

        await page.SaveCommand.ExecuteAsync(null);

        Assert.False(page.MessageIsError, page.Message);
        Assert.Equal(RouteTarget.Direct, Assert.Single(store.Saved).DefaultTarget);
        Assert.False(page.Dirty);
    });

    /// <summary>Мимо VPN ничего не уходит (блокировка, новое прямое правило, путь в VPN): вопроса нет.</summary>
    [Fact]
    public Task SaveWithoutLeavingVpn_DoesNotAsk() => WithBoardAsync(ThroughVpn, async (store, main, page) =>
    {
        main.Confirm = (_, _, _) => throw new InvalidOperationException("Неожиданное подтверждение");
        Add(page, RouteTarget.Direct, "198.51.100.0/24");
        Move(page, CardKind.Default, RouteTarget.Blocked);
        await page.SaveCommand.ExecuteAsync(null);
        Assert.False(page.MessageIsError, page.Message);

        Move(page, CardKind.Default, RouteTarget.Tunnel(Main1.Id));
        await page.SaveCommand.ExecuteAsync(null);
        Assert.False(page.MessageIsError, page.Message);
        Assert.Equal(2, store.Saved.Count);
    });

    /// <summary>Список обхода шёл вместе с «Остальным интернетом» (своей цели нет): его перенос напрямую тоже подтверждается.</summary>
    [Fact]
    public Task InheritedBypassToDirect_IsAsked() => WithBoardAsync(ThroughVpn, async (store, main, page) =>
    {
        Move(page, CardKind.Bypass, RouteTarget.Direct);
        string? text = null;
        main.Confirm = (_, body, _) => { text = body; return Task.FromResult(false); };

        await page.SaveCommand.ExecuteAsync(null);

        Assert.Contains("пойдут: «Обход блокировок».", text, StringComparison.Ordinal);
        Assert.Empty(store.Saved);
    });

    /// <summary>Пока открыт вопрос, на доске появился ещё один уход мимо VPN: без нового подтверждения он не сохраняется.</summary>
    [Fact]
    public Task BoardChangedDuringConfirmation_IsNotSaved() => WithBoardAsync(ThroughVpn, async (store, main, page) =>
    {
        Move(page, CardKind.Default, RouteTarget.Direct);
        main.Confirm = (_, _, _) => { Move(page, CardKind.Network, RouteTarget.Direct); return Task.FromResult(true); };

        await page.SaveCommand.ExecuteAsync(null);

        Assert.True(page.MessageIsError);
        Assert.Contains("пока было открыто подтверждение", page.Message, StringComparison.Ordinal);
        Assert.Empty(store.Saved);
        Assert.True(page.Dirty);
    });

    /// <summary>Сотня правил сразу: в вопросе первые десять и число остальных, иначе окно не помещается на экран.</summary>
    [Fact]
    public Task ManyRulesToDirect_AreShortened()
    {
        var settings = ThroughVpn with
        {
            Rules = Enumerable.Range(0, 100).Select(i => new UserRuleSetting { Cidr = $"203.0.{i}.0/24", Target = RouteTarget.Tunnel(Main1.Id) }).ToList(),
        };
        return WithBoardAsync(settings, async (_, main, page) =>
        {
            foreach (var card in Cards(page, RouteTarget.Tunnel(Main1.Id)).Where(c => c.Kind == CardKind.Network))
            {
                page.Move(card, Column(page, RouteTarget.Direct));
            }

            string? text = null;
            main.Confirm = (_, body, _) => { text = body; return Task.FromResult(false); };
            await page.SaveCommand.ExecuteAsync(null);

            Assert.Contains("подсеть 203.0.9.0/24, и ещё 90.", text, StringComparison.Ordinal);
            Assert.DoesNotContain("203.0.10.0/24", text, StringComparison.Ordinal);
        });
    }

    // ---------- Причина «Трафик заблокирован» ----------

    [Fact]
    public Task PausedAnchor_IsNamedOnHomeAndInNotification() => RunStaAsync(async () =>
    {
        var store = new FakeService();
        using var service = new ServiceConnection(store.SendAsync);
        using var main = new MainViewModel(service, new UiPreferences());
        var shown = new List<AppNotification>();
        main.Notify += shown.Add;
        store.Status = Status(ConnectionState.Connected, Tunnel("Основное", anchor: true, paused: false));
        await main.RefreshAsync();

        store.Status = Status(ConnectionState.TrafficBlocked, Tunnel("Основное", anchor: true, paused: true), Tunnel("Работа", anchor: false, paused: false));
        await main.RefreshAsync();

        Assert.Equal("Подключение «Основное» отключено вами: остальной интернет заблокирован. Включить обратно можно кнопкой в строке подключения ниже.", main.Home.ErrorText);
        Assert.False(main.Home.HasErrorAction);
        var notice = Assert.Single(shown);
        Assert.Equal("Подключение «Основное» отключено вами: остальной интернет заблокирован. Включить обратно можно на главной странице.", notice.Text);
        Assert.Equal(NotificationKind.Warning, notice.Kind);
    });

    /// <summary>Адаптера нет на самом деле - в том числе когда выключено только одно из двух подключений группы.</summary>
    [Fact]
    public Task MissingAdapter_IsStillNamed() => RunStaAsync(async () =>
    {
        var store = new FakeService();
        using var service = new ServiceConnection(store.SendAsync);
        using var main = new MainViewModel(service, new UiPreferences());
        var shown = new List<AppNotification>();
        main.Notify += shown.Add;
        store.Status = Status(ConnectionState.Connected);
        await main.RefreshAsync();

        store.Status = Status(ConnectionState.TrafficBlocked, Tunnel("Первое", anchor: true, paused: true), Tunnel("Второе", anchor: true, paused: false));
        await main.RefreshAsync();

        Assert.Equal("Основной адаптер недоступен — проверьте Wi-Fi или кабель.", main.Home.ErrorText);
        Assert.True(main.Home.HasErrorAction);
        Assert.Equal("Основной адаптер недоступен.", Assert.Single(shown).Text);
    });

    [Fact]
    public void BlockedByPause_NamesAllAndDoesNotClaimDefaultTraffic()
    {
        Assert.Equal("Подключения «Первое», «Второе» отключены вами: остальной интернет заблокирован.",
            UiText.BlockedByPause(Status(ConnectionState.TrafficBlocked, Tunnel("Первое", anchor: true, paused: true), Tunnel("Второе", anchor: true, paused: true))));
        // «Остальной интернет» идёт напрямую: заблокировано только назначенное выключенному подключению.
        Assert.Equal("Подключение «Основное» отключено вами: назначенный трафик заблокирован.",
            UiText.BlockedByPause(Status(ConnectionState.TrafficBlocked, Tunnel("Основное", anchor: false, paused: true) with { Role = ProfileRole.Primary }, Tunnel("Работа", anchor: false, paused: false))));
        Assert.Null(UiText.BlockedByPause(Status(ConnectionState.TrafficBlocked)));
        Assert.Null(UiText.BlockedByPause(Status(ConnectionState.Connected, Tunnel("Основное", anchor: true, paused: true))));
    }

    // ---------- «Отключить» ----------

    [Fact]
    public Task DisconnectButton_SaysProtectionStays() => RunStaAsync(async () =>
    {
        using var service = new ServiceConnection(new FakeService { Settings = ThroughVpn }.SendAsync);
        using var main = new MainViewModel(service, new UiPreferences());
        main.Home.OnStatus(Status(ConnectionState.Connected));
        Assert.Equal("Отключить (защита остаётся)", main.Home.ButtonText);
        Assert.Contains("часть интернета, которая шла через VPN, будет заблокирована", main.Home.ButtonHint, StringComparison.Ordinal);

        // Идёт команда: надпись говорит о ней, подсказка о нажатии не нужна.
        main.BusyAction = "Отключение…";
        Assert.Equal("Отключение…", main.Home.ButtonText);
        Assert.Null(main.Home.ButtonHint);
        main.BusyAction = null;

        main.Home.OnStatus(new StatusDto { Intent = Intent.Protected, ProtectionActive = true });
        Assert.Equal("Подключить", main.Home.ButtonText);
        Assert.Null(main.Home.ButtonHint);
        await Task.CompletedTask;
    });

    // ---------- Вспомогательное ----------

    private static StatusDto Status(ConnectionState state, params TunnelStatusDto[] tunnels) =>
        new() { State = state, Intent = Intent.Connected, ProtectionActive = true, ProfileName = "Основное", Tunnels = tunnels };

    private static TunnelStatusDto Tunnel(string name, bool anchor, bool paused) => new()
    {
        ProfileId = Guid.NewGuid(),
        Name = name,
        Role = ProfileRole.Secondary,
        IsAnchor = anchor,
        Paused = paused,
        State = paused ? ConnectionState.Disconnected : ConnectionState.Connected,
    };

    private static BoardColumn Column(RoutingViewModel page, RouteTarget target) => page.Columns.Single(c => c.Target == target);

    private static List<BoardCard> Cards(RoutingViewModel page, RouteTarget target) => Column(page, target).Cards.OfType<BoardCard>().ToList();

    private static void Move(RoutingViewModel page, CardKind kind, RouteTarget target) =>
        page.Move(page.Columns.SelectMany(c => c.Cards).OfType<BoardCard>().Single(c => c.Kind == kind && c.Title != "198.51.100.0/24"), Column(page, target));

    private static void Add(RoutingViewModel page, RouteTarget target, string text)
    {
        var column = Column(page, target);
        column.NewValue = text;
        column.AddCommand.Execute(null);
    }

    private static Task WithBoardAsync(AppSettings settings, Func<FakeService, MainViewModel, RoutingViewModel, Task> test) => RunStaAsync(async () =>
    {
        var store = new FakeService { Settings = settings };
        using var service = new ServiceConnection(store.SendAsync);
        using var main = new MainViewModel(service, new UiPreferences());
        await main.Routing.OnOpenedAsync();
        await test(store, main, main.Routing);
    });

    private sealed class FakeService
    {
        public AppSettings Settings { get; set; } = new();

        public StatusDto Status { get; set; } = new() { Intent = Intent.Off };

        public List<AppSettings> Saved { get; } = [];

        public Task<IpcResponse> SendAsync(IpcRequest request, CancellationToken cancellationToken)
        {
            switch (request)
            {
                case GetSettingsRequest:
                    return Task.FromResult(IpcResponse.Success(Settings));
                case GetStatusRequest:
                    return Task.FromResult(IpcResponse.Success(Status));
                case SaveSettingsRequest save:
                    Settings = save.Settings;
                    Saved.Add(save.Settings);
                    return Task.FromResult(IpcResponse.Success());
                default:
                    return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.BadRequest, "Неожиданный запрос " + request.GetType().Name));
            }
        }
    }

    private static Task RunStaAsync(Func<Task> action)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
            dispatcher.BeginInvoke(new Action(async () =>
            {
                try { await action(); completion.TrySetResult(); }
                catch (Exception ex) { completion.TrySetException(ex); }
                finally { dispatcher.BeginInvokeShutdown(DispatcherPriority.Background); }
            }));
            Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return completion.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
    }
}
