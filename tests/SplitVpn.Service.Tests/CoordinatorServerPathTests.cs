using SplitVpn.Core.Net;
using SplitVpn.Core.OpenConnect;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;
using SplitVpn.Service.Coordination;
using SplitVpn.Windows.Operations;

namespace SplitVpn.Service.Tests;

/// <summary>
/// Прямые пути к серверу VPN: адреса из DNS проверяются и ограничены числом, а пока сеанс есть, открыт только его путь.
/// </summary>
public sealed partial class CoordinatorTests
{
    private const string NamedServer = "vpn.example";

    private async Task<Coordinator> StartNamedServerAsync(params uint[] answer)
    {
        SaveSettings(Settings() with { Profiles = [_profile with { Server = NamedServer }] });
        _world.Resolver.Answers[NamedServer] = answer;
        return await StartAsync();
    }

    private List<uint> ServerRoutes(IEnumerable<uint> candidates) =>
        candidates.Where(a => _world.Routes.Current.Any(r => r.Destination == new Ipv4Cidr(a, 32) && r.InterfaceLuid == FakeWorld.WiFiLuid)).ToList();

    private async Task RefreshServerDnsAsync(Coordinator coordinator, params uint[] answer)
    {
        _world.Resolver.Answers[NamedServer] = answer;
        _world.Time.Advance(TimeSpan.FromHours(1));
        await coordinator.ReconcileAsync(CancellationToken.None);
        await CompleteDialAsync(coordinator);
    }

    [Theory]
    [InlineData("203.0.113.10", null)]
    [InlineData("192.168.1.50", null)]
    [InlineData("192.168.1.1", null)]
    [InlineData("10.20.30.40", null)]
    [InlineData("10.0.0.53", null)]
    [InlineData("192.168.1.100", "адрес этого компьютера")]
    [InlineData("127.0.0.1", "")]
    [InlineData("169.254.9.9", "")]
    [InlineData("224.0.0.5", "")]
    [InlineData("0.0.0.1", "")]
    [InlineData("8.8.8.8", "")]
    public void ServerAddress_LocalServersAreAllowed_ServiceAddressesAreNot(string text, string? problem)
    {
        var primary = new AdapterCandidate
        {
            InterfaceGuid = Guid.NewGuid(), Name = "Wi-Fi", DefaultGateway = Ipv4.Parse("192.168.1.1"), IsUp = true,
            OnLinkPrefixes = [Ipv4Cidr.Parse("192.168.1.0/24")], Addresses = [Ipv4.Parse("192.168.1.100")],
        };
        uint[] dns = [Ipv4.Parse("8.8.8.8"), Ipv4.Parse("10.0.0.53")];

        var actual = Coordinator.ServerAddressProblem(Ipv4.Parse(text), primary, dns);

        if (problem is null)
        {
            Assert.Null(actual);
        }
        else
        {
            Assert.NotNull(actual);
            Assert.Contains(problem, actual, StringComparison.Ordinal);
        }
    }

    /// <summary>DNS чужой сети отдал десятки адресов и служебные вперемешку: открыты первые восемь годных, в порядке ответа.</summary>
    [Fact]
    public async Task ServerAnswer_IsFilteredAndCapped_InResolverOrder()
    {
        var usable = Enumerable.Range(0, 20).Select(i => Ipv4.Parse("203.0.113.200") - (uint)i).ToArray();
        var loopback = Ipv4.Parse("127.0.0.1");
        var coordinator = await StartNamedServerAsync([loopback, .. usable]);

        await ConnectAsync(coordinator);

        var expected = usable.Take(Coordinator.MaxServerAddresses).ToList();
        Assert.Equal(8, expected.Count);
        Assert.Equal(expected, coordinator.Facts.Tunnels[_profile.Id].ServerAddresses);
        Assert.Equal(expected, ServerRoutes(usable));
        Assert.Equal(expected, _world.Proxy.Pinned[NamedServer]);
        Assert.Single(_world.Journal.Since(0), e => e.Text.Contains("отброшены адреса 127.0.0.1", StringComparison.Ordinal));
    }

    /// <summary>DNS чередует адреса большого сервера: известные остаются в наборе, иначе маршруты менялись бы каждый час.</summary>
    [Fact]
    public async Task ServerAnswer_RotatedBeyondLimit_KeepsKnownAddresses()
    {
        var all = Enumerable.Range(0, 12).Select(i => Ipv4.Parse("203.0.113.100") + (uint)i).ToArray();
        var coordinator = await StartNamedServerAsync(all);
        await ConnectAsync(coordinator);
        var known = coordinator.Facts.Tunnels[_profile.Id].ServerAddresses.ToHashSet();

        await RefreshServerDnsAsync(coordinator, [.. all.Skip(6), .. all.Take(6)]);

        Assert.Equal(known, coordinator.Facts.Tunnels[_profile.Id].ServerAddresses.ToHashSet());
    }

    /// <summary>Сервер дома или в офисе за основным адаптером - обычный случай: подключение к частному адресу работает.</summary>
    [Fact]
    public async Task ServerInLocalNetwork_Connects()
    {
        var home = Ipv4.Parse("192.168.1.50");
        var coordinator = await StartNamedServerAsync(home);

        await ConnectAsync(coordinator);

        Assert.True(coordinator.Facts.Tunnels[_profile.Id].IsUp);
        Assert.Equal([home], coordinator.Facts.Tunnels[_profile.Id].ServerAddresses);
        Assert.Equal([home], _world.Proxy.Pinned[NamedServer]);
    }

    /// <summary>Сервер внутри сети, которую пользователь заблокировал: подключение к нему важнее правила, как и раньше.</summary>
    [Fact]
    public async Task ServerInsideBlockedNetwork_StillConnects()
    {
        var server = Ipv4.Parse("93.184.216.34");
        SaveSettings(Settings() with
        {
            Profiles = [_profile with { Server = NamedServer }],
            Rules = [new UserRuleSetting { Cidr = "93.184.216.0/24", Target = RouteTarget.Blocked }],
        });
        _world.Resolver.Answers[NamedServer] = [server];
        var coordinator = await StartAsync();

        await ConnectAsync(coordinator);

        Assert.True(coordinator.Facts.Tunnels[_profile.Id].IsUp);
        Assert.Equal([server], ServerRoutes([server]));
    }

    /// <summary>Годных адресов нет ни в ответе, ни в памяти: дозвона нет, причина видна пользователю.</summary>
    [Fact]
    public async Task ServerAnswer_WithoutUsableAddresses_ExplainsAndDoesNotDial()
    {
        var coordinator = await StartNamedServerAsync(Ipv4.Parse("127.0.0.1"), Ipv4.Parse("169.254.1.1"));

        await ConnectAsync(coordinator);

        Assert.Equal(0, _world.Ras.Dials);
        var text = coordinator.Facts.Tunnels[_profile.Id].LastErrorText;
        Assert.Contains("нет допустимых адресов", text, StringComparison.Ordinal);
        Assert.Contains("169.254.1.1", text, StringComparison.Ordinal);
    }

    /// <summary>
    /// Ежечасное разрешение имени при поднятом сеансе новых путей не открывает и путь сеанса не закрывает; имя в DNS
    /// отвечает открытым адресом. После обрыва новый дозвон идёт уже к новому адресу.
    /// </summary>
    [Fact]
    public async Task ServerMoved_WhileConnected_OpensNewPathOnlyForNextDial()
    {
        var coordinator = await StartNamedServerAsync(FakeWorld.Server);
        await ConnectAsync(coordinator);
        uint[] both = [FakeWorld.Server, FakeWorld.SecondServer];

        await RefreshServerDnsAsync(coordinator, FakeWorld.SecondServer);

        Assert.Equal([FakeWorld.SecondServer], coordinator.Facts.Tunnels[_profile.Id].ServerAddresses);
        Assert.Equal([FakeWorld.Server], ServerRoutes(both));
        Assert.NotEqual(DecisionSource.Server, coordinator.Facts.Policy!.Classify(FakeWorld.SecondServer).Source);
        Assert.Equal([FakeWorld.Server], _world.Proxy.Pinned[NamedServer]);
        Assert.True(_world.Ras.Connected);

        _world.Ras.Drop();
        _world.Routes.ServerAddress = FakeWorld.SecondServer;
        await TickAsync(coordinator);
        _world.Time.Advance(TimeSpan.FromSeconds(10));
        await TickAsync(coordinator);

        Assert.True(coordinator.Facts.Tunnels[_profile.Id].IsUp);
        Assert.Equal([FakeWorld.SecondServer], ServerRoutes(both));
        Assert.Equal([FakeWorld.SecondServer], _world.Proxy.Pinned[NamedServer]);
        Assert.False(_world.Routes.ServerRouteLostWhileConnected);
    }

    /// <summary>
    /// У сервера несколько адресов: до сеанса открыты все (RAS перебирает их сам), после - только адрес, с которым
    /// соединился RAS. Перезапуск службы подхватывает живой сеанс, не теряя его пути. Следующему дозвону снова доступны все.
    /// </summary>
    [Fact]
    public async Task ServerWithSeveralAddresses_KeepsOnlySessionEndpoint()
    {
        uint[] both = [FakeWorld.Server, FakeWorld.SecondServer];
        _world.Ras.ServerEndpoint = FakeWorld.SecondServer;
        _world.Routes.ServerAddress = FakeWorld.SecondServer;
        List<uint> duringDial = [];
        _world.Ras.BeforeSaveEntry = _ => duringDial = ServerRoutes(both);
        var coordinator = await StartNamedServerAsync(both);

        await ConnectAsync(coordinator);

        Assert.Equal(both, duringDial);
        Assert.Equal([FakeWorld.SecondServer], ServerRoutes(both));
        Assert.Equal([FakeWorld.SecondServer], _world.Proxy.Pinned[NamedServer]);

        coordinator = await StartAsync();
        Assert.Equal(1, _world.Ras.Dials);
        Assert.Equal([FakeWorld.SecondServer], ServerRoutes(both));
        Assert.False(_world.Routes.ServerRouteLostWhileConnected);

        await PauseAsync(coordinator, _profile.Id, paused: true);
        Assert.Equal(both, ServerRoutes(both));
    }

    /// <summary>RAS не сообщил адрес или назвал неизвестный: открытыми остаются адреса, с которыми начат дозвон.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("198.51.100.99")]
    public async Task SessionEndpoint_UnknownOrForeign_KeepsDialedAddresses(string? endpoint)
    {
        uint[] both = [FakeWorld.Server, FakeWorld.SecondServer];
        _world.Ras.ServerEndpoint = endpoint is null ? null : Ipv4.Parse(endpoint);
        var coordinator = await StartNamedServerAsync(both);

        await ConnectAsync(coordinator);

        Assert.Equal(both, ServerRoutes(both));
        Assert.Equal(both, _world.Proxy.Pinned[NamedServer]);
        Assert.Empty(ServerRoutes([Ipv4.Parse("198.51.100.99")]));
    }

    /// <summary>
    /// Шлюз AnyConnect сменил адрес при живом сеансе: разрешение имени по сроку пути не открывает, а запрос самого
    /// помощника при переподключении - открывает, прежний адрес остаётся.
    /// </summary>
    [Fact]
    public async Task AnyConnect_GatewayMoved_OpensWhenHelperAsks()
    {
        var moved = Ipv4.Parse("198.51.100.77");
        var coordinator = await StartWithAnyConnectAsync();
        var session = await EstablishSessionAsync(coordinator, GatewaySession());
        _world.Resolver.Answers[Gateway] = [moved];
        _world.Time.Advance(TimeSpan.FromHours(1));
        await coordinator.ReconcileAsync(CancellationToken.None);
        await CompleteDialAsync(coordinator);
        Assert.Equal([GatewayAddress], ServerRoutes([GatewayAddress, moved]));

        session.Emit(new ResolveHostEvent(Gateway));
        await CompleteDialAsync(coordinator);

        Assert.Equal([GatewayAddress, moved], ServerRoutes([GatewayAddress, moved]));
        var reply = session.Commands.OfType<ResolveReplyCommand>().Last(c => c.Host == Gateway);
        Assert.Equal("198.51.100.77", reply.Address);
    }
}
