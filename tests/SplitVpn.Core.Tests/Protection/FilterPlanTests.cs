using System.Net;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;

namespace SplitVpn.Core.Tests.Protection;

/// <summary>
/// Проверка схемы весов на модели арбитража WFP внутри одного sublayer: срабатывает совпавший фильтр
/// с наибольшим весом, при равенстве Block сильнее Permit.
/// </summary>
public partial class FilterPlanTests
{
    private const ulong WiFi = 8;
    private const ulong Radmin = 19;
    private const ulong Tunnel = 77;
    private const ulong SecondTunnel = 78;
    private const string ServiceExe = @"C:\Program Files\SplitVpn\SplitVpn.Service.exe";

    private static readonly uint Server = Ipv4.Parse("203.0.113.20");
    private static readonly uint RouterDns = Ipv4.Parse("192.168.1.1");
    private static readonly uint Yandex = Ipv4.Parse("77.88.55.242");
    private static readonly uint Cloudflare = Ipv4.Parse("1.1.1.1");
    private static readonly uint BlockedByRule = Ipv4.Parse("45.10.0.1");
    private static readonly uint SecondServer = Ipv4.Parse("203.0.113.200");
    private static readonly uint SecondNetwork = Ipv4.Parse("13.107.1.1");
    private static readonly uint RemoteLan = Ipv4.Parse("192.168.100.209");

    [Theory]
    [InlineData(VpnProtocol.L2tpIpsec, 17, 500, true)]
    [InlineData(VpnProtocol.L2tpIpsec, 17, 4500, true)]
    [InlineData(VpnProtocol.L2tpIpsec, 17, 1701, true)]
    [InlineData(VpnProtocol.Ikev2, 17, 1701, false)]
    [InlineData(VpnProtocol.Ikev2, 50, 0, true)]
    [InlineData(VpnProtocol.Ikev2, 4, 0, true)]
    [InlineData(VpnProtocol.Ikev2, 6, 443, false)]
    [InlineData(VpnProtocol.Pptp, 6, 1723, true)]
    [InlineData(VpnProtocol.Pptp, 47, 0, true)]
    [InlineData(VpnProtocol.Pptp, 17, 4500, false)]
    [InlineData(VpnProtocol.AnyConnect, 6, 443, true)]
    [InlineData(VpnProtocol.AnyConnect, 17, 443, true)]
    [InlineData(VpnProtocol.AnyConnect, 17, 500, false)]
    [InlineData(VpnProtocol.AnyConnect, 50, 0, false)]
    public void TransportExceptionsAreLimitedToServerAndPrimary(VpnProtocol protocol, byte ipProtocol, ushort port, bool allowed)
    {
        var baseline = Inputs(tunnel: null);
        var filters = All(baseline with { Tunnels = [.. baseline.Tunnels.Select(t => t.ServesDefault ? t with { Protocol = protocol } : t)] });
        Assert.Equal(allowed ? FilterAction.Permit : FilterAction.Block, Evaluate(filters, Packet.V4(Server, ipProtocol, port, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Server, ipProtocol, port, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Cloudflare, ipProtocol, port, WiFi)));
    }

    /// <summary>Аудит ID75/76: порты, о которых сеанс AnyConnect узнал от шлюза, открыты только к серверу и только своим протоколом.</summary>
    [Fact]
    public void AnyConnect_GatewayPortsArePermittedPerProtocol()
    {
        var baseline = Inputs(tunnel: null);
        var filters = All(baseline with
        {
            Tunnels = [.. baseline.Tunnels.Select(t => t.ServesDefault
                ? t with { Protocol = VpnProtocol.AnyConnect, GatewayTcpPorts = [8443], GatewayUdpPorts = [4443] }
                : t)],
        });

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.V4(Server, 6, 8443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.V4(Server, 17, 4443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Server, 17, 8443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Server, 6, 4443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Cloudflare, 6, 8443, WiFi)));
    }

    [Fact]
    public void Connected_SplitsTrafficWithoutLeaks()
    {
        var filters = All(Inputs(tunnel: Tunnel));

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Yandex, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Udp(Yandex, 53, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Udp(Cloudflare, 53, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(BlockedByRule, 443, Tunnel)));
    }

    [Fact]
    public void LocalNetworks_FollowLocalAccessSetting()
    {
        var on = All(Inputs(tunnel: Tunnel));
        var off = All(Inputs(tunnel: Tunnel) with { LocalAccess = false });

        Assert.Equal(FilterAction.Permit, Evaluate(on, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(on, Tcp(Ipv4.Parse("26.1.2.3"), 80, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(off, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(off, Tcp(Ipv4.Parse("26.1.2.3"), 80, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(off, Packet.Dhcp(WiFi)));
    }

    [Fact]
    public void TrustedAdapter_PassesWithoutLocalAccess_ButDnsAndUserBlocksStillApply()
    {
        var filters = All(Inputs(tunnel: Tunnel) with { LocalAccess = false, TrustedAdapters = [RadminAdapter] });

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Ipv4.Parse("26.1.2.3"), 80, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Udp(Ipv4.Parse("26.1.2.3"), 7777, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Udp(Ipv4.Parse("26.1.2.3"), 53, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(BlockedByRule, 443, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
    }

    [Fact]
    public void TrustedAdapter_PassesDuringOutageWithAllPublicBlocked()
    {
        var filters = All(Inputs(tunnel: null) with { OutageMode = OutageMode.BlockAllPublic, TrustedAdapters = [RadminAdapter] });

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Ipv4.Parse("26.1.2.3"), 80, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
    }

    /// <summary>
    /// Итерация 12: разрешение доверенного адаптера ограничено его сетями и локальными диапазонами. При обрыве в режиме
    /// «Блокировать весь публичный» публичный интернет через него (выход Tailscale, ZeroTier) не выпускается.
    /// </summary>
    [Fact]
    public void TrustedAdapter_DoesNotCarryPublicInternetDuringOutage()
    {
        var filters = All(Inputs(tunnel: null) with { OutageMode = OutageMode.BlockAllPublic, TrustedAdapters = [RadminAdapter] });

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Yandex, 443, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V6("2a00:1450:4001::1", 6, 443, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Ipv4.Parse("100.100.1.2"), 443, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.V6("fd7a:115c:a1e0::1", 6, 443, Radmin)));

        // Без запомненных сетей - только локальные диапазоны.
        var bare = All(Inputs(tunnel: null) with
        {
            OutageMode = OutageMode.BlockAllPublic,
            LocalAccess = false,
            TrustedAdapters = [new TrustedAdapterInput(Radmin, "Radmin VPN")],
        });
        Assert.Equal(FilterAction.Block, Evaluate(bare, Tcp(Ipv4.Parse("26.1.2.3"), 80, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(bare, Tcp(Ipv4.Parse("10.1.2.3"), 80, Radmin)));
    }

    private static readonly TrustedAdapterInput RadminAdapter = new(Radmin, "Radmin VPN") { Prefixes = [Ipv4Cidr.Parse("26.0.0.0/8")] };

    [Fact]
    public void PrimaryAdapter_IsNeverAddedAsTrusted()
    {
        var filters = FilterPlanBuilder.BuildRuntime(Inputs(tunnel: Tunnel) with { TrustedAdapters = [new TrustedAdapterInput(WiFi, "Wi-Fi")] });

        Assert.DoesNotContain(filters, f => f.Name.StartsWith("Доверенный адаптер", StringComparison.Ordinal));
    }

    [Fact]
    public void OtherInterfaceWithDefaultRoute_CannotCarryDirectOrVpnTraffic()
    {
        var filters = All(Inputs(tunnel: null));

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Yandex, 443, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, Radmin)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Server, 443, Radmin)));
    }

    [Fact]
    public void Outage_BlockVpnTraffic_KeepsRussiaAndServerTransport()
    {
        var filters = All(Inputs(tunnel: null));

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Yandex, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Server, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Udp(RouterDns, 53, WiFi, ServiceExe, system: true)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Udp(RouterDns, 53, WiFi, @"C:\Windows\explorer.exe", system: false)));
    }

    /// <summary>Аудит ID87: разрешение DNS службы действует только через основной адаптер, если он известен.</summary>
    [Fact]
    public void ServiceDns_PermittedOnlyThroughPrimaryAdapter()
    {
        var filters = All(Inputs(tunnel: Tunnel));

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Udp(RouterDns, 53, WiFi, ServiceExe, system: true)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Udp(RouterDns, 53, Radmin, ServiceExe, system: true)));

        var unknownPrimary = FilterPlanBuilder.BuildRuntime(Inputs(tunnel: Tunnel) with { PrimaryLuid = null });
        var permit = Assert.Single(unknownPrimary, f => f.Name.StartsWith("DNS службы", StringComparison.Ordinal));
        Assert.DoesNotContain(permit.Conditions, c => c is LocalInterfaceCondition);
    }

    [Fact]
    public void Outage_BlockAllPublic_BlocksRussiaButNotLocalOrServer()
    {
        var filters = All(Inputs(tunnel: null) with { OutageMode = OutageMode.BlockAllPublic });

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Yandex, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Server, 443, WiFi)));
    }

    [Fact]
    public void Outage_AllowAll_OpensTrafficButKeepsDnsGuard_AndNotForManualDisconnect()
    {
        var outage = All(Inputs(tunnel: null) with { OutageMode = OutageMode.AllowAll });
        var manual = All(Inputs(tunnel: null) with { OutageMode = OutageMode.AllowAll, Intent = Intent.Protected });

        Assert.Equal(FilterAction.Permit, Evaluate(outage, Tcp(Cloudflare, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(outage, Udp(Yandex, 53, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(manual, Tcp(Cloudflare, 443, WiFi)));
    }

    [Fact]
    public void Ipv6_PublicBlocked_LinkLocalAndNdAllowed()
    {
        var filters = All(Inputs(tunnel: Tunnel));

        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V6("2a00:1450:4001::1", 6, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.V6("fe80::1", 6, 445, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.V6("ff02::1", FilterPlanBuilder.ProtocolIcmpV6, 0, WiFi, localPort: 135)));
    }

    [Fact]
    public void AfterReboot_OnlyBaseRemains_AndIsStricter()
    {
        var filters = FilterPlanBuilder.BuildBase(Inputs(tunnel: null));

        Assert.All(filters, f => Assert.Equal(FilterGroup.Base, f.Group));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Yandex, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Server, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Packet.Loopback()));
    }

    [Fact]
    public void Groups_AreSeparatedByLifetime()
    {
        var inputs = Inputs(tunnel: Tunnel);

        Assert.DoesNotContain(FilterPlanBuilder.BuildBase(inputs), f => f.Conditions.OfType<LocalInterfaceCondition>().Any());
        Assert.All(FilterPlanBuilder.BuildDirect(inputs), f => Assert.Equal(
            f.Action == FilterAction.Permit ? FilterPlanBuilder.WeightDirect : FilterPlanBuilder.WeightRouteGuard, f.Weight));
        Assert.Contains(FilterPlanBuilder.BuildRuntime(inputs), f => f.Weight == FilterPlanBuilder.WeightTunnel);
    }

    private static readonly Guid TunnelA = new("aaaaaaaa-0000-0000-0000-000000000001");
    private static readonly Guid TunnelB = new("bbbbbbbb-0000-0000-0000-000000000002");
    private static readonly Guid GroupAb = new("cccccccc-0000-0000-0000-000000000003");

    private static ProtectionInputs Inputs(ulong? tunnel) => Inputs(tunnel, null);

    /// <summary>Основной туннель несёт «остальной интернет»; второй, если задан, — сеть 13.107.0.0/16.</summary>
    private static ProtectionInputs Inputs(
        ulong? tunnel,
        ulong? second,
        IReadOnlyList<PinnedHost>? pins = null,
        IReadOnlyList<Guid>? group = null,
        IReadOnlyList<UserRule>? extraRules = null,
        uint? server = null)
    {
        var mainServer = server ?? Server;
        var policy = PolicyCompiler.Compile(new PolicyInput
        {
            PinnedHosts = pins ?? [],
            Groups = group is null ? [] : [new TunnelGroup(GroupAb, group)],
            DefaultTarget = RouteTarget.Tunnel(TunnelA),
            Geo = RangeSet.From(new[] { Ipv4Cidr.Parse("77.88.0.0/18") }),
            Rules =
            [
                new UserRule(Ipv4Cidr.Parse("45.10.0.0/16"), RouteTarget.Blocked),
                new UserRule(Ipv4Cidr.Parse("13.107.0.0/16"), RouteTarget.Tunnel(TunnelB)),
                new UserRule(Ipv4Cidr.Parse("192.168.100.0/24"), RouteTarget.Tunnel(TunnelB)),
                .. extraRules ?? [],
            ],
            ServerAddresses = [mainServer],
            ServiceDnsAddresses = [RouterDns],
            OnLinePrefixes = [Ipv4Cidr.Parse("192.168.1.0/24"), Ipv4Cidr.Parse("26.0.0.0/8")],
        });
        return new ProtectionInputs
        {
            Policy = policy,
            PrimaryLuid = WiFi,
            Tunnels =
            [
                new TunnelInput { Id = TunnelA, Name = "Основной", Luid = tunnel, ServerAddresses = [mainServer], ServesDefault = true },
                new TunnelInput { Id = TunnelB, Name = "Второй", Luid = second, ServerAddresses = [SecondServer] },
            ],
            ServiceDnsAddresses = [RouterDns],
            ServiceExecutablePath = ServiceExe,
            OnLinkPrefixes = [Ipv4Cidr.Parse("192.168.1.0/24"), Ipv4Cidr.Parse("26.0.0.0/8")],
        };
    }

    [Fact]
    public void SecondTunnel_Up_CarriesOnlyItsOwnNetworks()
    {
        var filters = All(Inputs(Tunnel, SecondTunnel));

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondNetwork, 443, SecondTunnel)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 443, Tunnel)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondServer, 443, WiFi)));
    }

    [Fact]
    public void SecondTunnel_Down_BlocksItsNetworks_InsteadOfLeakingIntoMainTunnel()
    {
        var filters = All(Inputs(Tunnel, second: null));

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 443, Tunnel)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondServer, 443, WiFi)));
    }

    [Fact]
    public void PrivateNetworkRule_GoesOnlyThroughItsTunnel()
    {
        var up = All(Inputs(Tunnel, SecondTunnel));
        Assert.Equal(FilterAction.Permit, Evaluate(up, Tcp(RemoteLan, 3389, SecondTunnel)));

        // Туннель сети лежит: «Локальный доступ» не должен выпустить её адреса ни в Wi-Fi, ни в основной туннель.
        var down = All(Inputs(Tunnel, second: null));
        Assert.Equal(FilterAction.Block, Evaluate(down, Tcp(RemoteLan, 3389, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(down, Tcp(RemoteLan, 3389, Tunnel)));
        Assert.Equal(FilterAction.Permit, Evaluate(down, Tcp(Ipv4.Parse("192.168.1.50"), 80, WiFi)));
    }

    [Fact]
    public void DomainRules_PinDirectHostsAndBlockOthers()
    {
        var inputs = Inputs(Tunnel, SecondTunnel, pins:
        [
            new PinnedHost(Cloudflare, RouteTarget.Direct),
            new PinnedHost(Ipv4.Parse("151.101.1.5"), RouteTarget.Blocked),
        ]);
        var filters = All(inputs);

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Ipv4.Parse("151.101.1.5"), 443, Tunnel)));
        Assert.All(FilterPlanBuilder.BuildDynamic(inputs), f => Assert.Equal(FilterGroup.Dynamic, f.Group));
    }

    [Fact]
    public void DomainRule_IntoUnavailableTunnel_BlocksInsteadOfLeakingDirectly()
    {
        var host = Ipv4.Parse("151.101.1.69");
        var filters = All(Inputs(Tunnel, second: null, pins: [new PinnedHost(host, RouteTarget.Tunnel(TunnelB))]));

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(host, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(host, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(host, 443, Radmin)));
    }

    [Fact]
    public void DomainRule_IntoAvailableTunnel_LeavesOnlyThroughThatTunnel()
    {
        var host = Ipv4.Parse("151.101.1.69");
        var filters = All(Inputs(Tunnel, SecondTunnel, pins: [new PinnedHost(host, RouteTarget.Tunnel(TunnelB))]));

        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(host, 443, SecondTunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(host, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(host, 443, Tunnel)));
    }

    [Fact]
    public void DomainRule_IntoGroup_FollowsItsLiveMember_AndBlocksWhenGroupIsDown()
    {
        var host = Ipv4.Parse("151.101.1.69");
        var live = Inputs(Tunnel, SecondTunnel, pins: [new PinnedHost(host, RouteTarget.Group(GroupAb))], group: [TunnelB]);
        var down = Inputs(Tunnel, second: null, pins: [new PinnedHost(host, RouteTarget.Group(GroupAb))], group: []);

        Assert.Equal(RouteTarget.Tunnel(TunnelB), Assert.Single(live.Policy.Pins).Target);
        Assert.Equal(FilterAction.Permit, Evaluate(All(live), Tcp(host, 443, SecondTunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(All(live), Tcp(host, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(All(down), Tcp(host, 443, WiFi)));
    }

    [Fact]
    public void DomainRule_DoesNotPinServerOrServiceDnsAddresses()
    {
        var inputs = Inputs(Tunnel, SecondTunnel, pins:
        [
            new PinnedHost(Server, RouteTarget.Tunnel(TunnelB)),
            new PinnedHost(RouterDns, RouteTarget.Tunnel(TunnelB)),
        ]);

        Assert.Empty(inputs.Policy.Pins);
        Assert.Equal(FilterAction.Permit, Evaluate(All(inputs), Tcp(Server, 443, WiFi)));
    }

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("240.0.0.1")]
    [InlineData("224.0.0.251")]
    [InlineData("255.255.255.255")]
    public void DomainRule_DoesNotPinReservedOrLinkScopeAddresses(string address)
    {
        // Блокирующий DNS отвечает 0.0.0.0: закрепление дало бы маршрут 0.0.0.0/32 в туннель.
        var inputs = Inputs(Tunnel, SecondTunnel, pins: [new PinnedHost(Ipv4.Parse(address), RouteTarget.Tunnel(TunnelB))]);

        Assert.Empty(inputs.Policy.Pins);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ServerWithExplicitDirectRule_AllowsAnyTrafficOverPrimary_ConnectedOrNot(bool connected)
    {
        // Публичный адрес: документационный 203.0.113.0/24 перекрыт слоем зарезервированных диапазонов.
        var server = Ipv4.Parse("5.129.236.106");
        var rule = new UserRule(new Ipv4Cidr(server, 32), RouteTarget.Direct);
        var withRule = Ikev2(Inputs(connected ? Tunnel : null, null, extraRules: [rule], server: server));
        var withoutRule = Ikev2(Inputs(connected ? Tunnel : null, null, server: server));
        var ssh = Tcp(server, 22, WiFi);

        var permit = Assert.Single(FilterPlanBuilder.BuildDirect(withRule), f => f.Action == FilterAction.Permit
            && f.Conditions.Contains(new RemoteRangeV4(server, server)));
        Assert.True(permit.Weight > FilterPlanBuilder.WeightBlockAll);
        Assert.Equal(FilterAction.Permit, Evaluate(All(withRule), ssh));
        Assert.Equal(FilterAction.Block, Evaluate(All(withRule), Tcp(server, 22, Radmin)));
        Assert.Equal(FilterAction.Permit, Evaluate(All(withRule), Packet.V4(server, FilterPlanBuilder.ProtocolUdp, 500, WiFi)));

        // Адрес сервера по-прежнему принадлежит слою серверов: доменное правило его не закрепит.
        Assert.Equal(Decision.Server, withRule.Policy.Classify(server).Decision);

        // Без явного правила к серверу проходит только транспорт IKEv2.
        Assert.Empty(withoutRule.Policy.DirectServerAddresses);
        Assert.Equal(FilterAction.Block, Evaluate(All(withoutRule), ssh));
        Assert.Equal(FilterAction.Permit, Evaluate(All(withoutRule), Packet.V4(server, FilterPlanBuilder.ProtocolUdp, 4500, WiFi)));

        static ProtectionInputs Ikev2(ProtectionInputs inputs) =>
            inputs with { Tunnels = [.. inputs.Tunnels.Select(t => t.ServesDefault ? t with { Protocol = VpnProtocol.Ikev2 } : t)] };
    }

    [Fact]
    public void Outage_IsDrivenByTunnelThatCarriesTheRestOfInternet()
    {
        Assert.True(FilterPlanBuilder.IsOutage(Inputs(tunnel: null, second: SecondTunnel)));
        Assert.False(FilterPlanBuilder.IsOutage(Inputs(tunnel: Tunnel, second: null)));
    }

    private static List<FilterSpec> All(ProtectionInputs inputs) =>
        [
            .. FilterPlanBuilder.BuildBase(inputs),
            .. FilterPlanBuilder.BuildRuntime(inputs),
            .. FilterPlanBuilder.BuildDynamic(inputs),
            .. FilterPlanBuilder.BuildDirect(inputs),
        ];

    private static Packet Tcp(uint remote, ushort port, ulong luid) => Packet.V4(remote, FilterPlanBuilder.ProtocolTcp, port, luid);

    private static Packet Udp(uint remote, ushort port, ulong luid, string app = @"C:\app.exe", bool system = false) =>
        Packet.V4(remote, FilterPlanBuilder.ProtocolUdp, port, luid) with { AppPath = app, IsSystem = system };

    [Fact]
    public void InboundTcp_OnlyOnPrimaryWhileDefaultTunnelIsUp()
    {
        var inputs = Inputs(tunnel: Tunnel);
        var filters = All(inputs);
        var tcp = Tcp(Cloudflare, 51234, WiFi);
        Assert.Equal(FilterAction.Permit, Evaluate(filters, tcp, inbound: true));
        Assert.Equal(FilterAction.Block, Evaluate(filters, tcp));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 51234, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 51234, Radmin), inbound: true));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(BlockedByRule, 51234, WiFi), inbound: true));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Packet.V4(Cloudflare, FilterPlanBuilder.ProtocolUdp, 51234, WiFi), inbound: true));
        Assert.DoesNotContain(All(inputs with { PrimaryLuid = null }), f => f.InboundOnly);
        Assert.DoesNotContain(All(Inputs(tunnel: null)), f => f.InboundOnly);
    }

    [Fact]
    public void InboundTcp_RespectsDomainBlockLocalAccessAndAdapterChange()
    {
        var blocked = Inputs(Tunnel, second: null, pins: [new PinnedHost(Cloudflare, RouteTarget.Blocked)]);
        var client = Tcp(Cloudflare, 50500, WiFi);
        Assert.Equal(FilterAction.Block, Evaluate(All(blocked), client, inbound: true));

        var inputs = Inputs(Tunnel) with { LocalAccess = false };
        Assert.Equal(FilterAction.Block, Evaluate(All(inputs), Tcp(Ipv4.Parse("192.168.1.23"), 50500, WiFi), inbound: true));
        var rebound = All(inputs with { PrimaryLuid = Radmin });
        Assert.Equal(FilterAction.Block, Evaluate(rebound, client, inbound: true));
        Assert.Equal(FilterAction.Permit, Evaluate(rebound, Tcp(Cloudflare, 50500, Radmin), inbound: true));
    }

    private static FilterAction Evaluate(IEnumerable<FilterSpec> filters, Packet packet, bool inbound = false)
    {
        var list = filters as IReadOnlyCollection<FilterSpec> ?? filters.ToList();
        AssertOneConditionPerField(list);
        var matched = list
            .Where(f => inbound || !f.InboundOnly)
            .Where(f => FamilyMatches(f.Family, packet.IsV6) && f.Conditions.All(c => Matches(c, packet)))
            .OrderByDescending(f => f.Weight)
            .ThenByDescending(f => f.Action == FilterAction.Block)
            .FirstOrDefault();
        return matched?.Action ?? FilterAction.Permit;
    }

    /// <summary>
    /// Модель <see cref="Evaluate"/> объединяет условия фильтра через «и», а WFP условия одного поля объединяет через «или»
    /// (на этом держится развёртка <see cref="RemoteRangesV4"/> в WfpOps.AddFilter). Модель верна, только пока у фильтра
    /// не больше одного условия на поле: иначе тест разрешал бы то, что настоящий WFP пропускает шире.
    /// </summary>
    private static void AssertOneConditionPerField(IEnumerable<FilterSpec> filters)
    {
        foreach (var filter in filters)
        {
            var repeated = filter.Conditions.GroupBy(ConditionField).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
            Assert.True(repeated.Count == 0,
                $"фильтр «{filter.Name}»: несколько условий на поле {string.Join(", ", repeated)} - WFP объединит их через «или»");
        }
    }

    /// <summary>Поле WFP, которое проверяет условие (как в WfpOps.BuildCondition).</summary>
    private static string ConditionField(FilterCondition condition) => condition switch
    {
        LoopbackCondition => "FLAGS",
        RemoteRangeV4 or RemoteRangesV4 or RemoteAddressNotV4 or RemotePrefixV6 => "IP_REMOTE_ADDRESS",
        RemotePortCondition => "IP_REMOTE_PORT",
        LocalPortRange => "IP_LOCAL_PORT",
        ProtocolCondition => "IP_PROTOCOL",
        LocalInterfaceCondition => "IP_LOCAL_INTERFACE",
        AppIdCondition => "ALE_APP_ID",
        LocalSystemUserCondition => "ALE_USER_ID",
        _ => throw new NotSupportedException(condition.GetType().Name),
    };

    /// <summary>Инвариант модели - на всех планах: без туннелей, с одним и двумя, со всеми протоколами и группой.</summary>
    [Fact]
    public void GeneratedPlans_HaveAtMostOneConditionPerField()
    {
        var plans = new List<ProtectionInputs>
        {
            Inputs(tunnel: null),
            Inputs(tunnel: Tunnel),
            Inputs(Tunnel, SecondTunnel),
            Inputs(null, SecondTunnel),
            Inputs(Tunnel, SecondTunnel, group: [TunnelA, TunnelB]),
            Inputs(Tunnel, null, extraRules: [new UserRule(Ipv4Cidr.Parse("203.0.113.0/24"), RouteTarget.Direct)]),
        };
        foreach (var protocol in Enum.GetValues<VpnProtocol>())
        {
            foreach (var luid in new ulong?[] { null, Tunnel })
            {
                var baseline = Inputs(luid, SecondTunnel);
                plans.Add(baseline with
                {
                    Tunnels = [.. baseline.Tunnels.Select(t => t with { Protocol = protocol, GatewayTcpPorts = [8443], GatewayUdpPorts = [4443] })],
                });
            }
        }

        foreach (var plan in plans)
        {
            var filters = All(plan);
            Assert.NotEmpty(filters);
            AssertOneConditionPerField(filters);
        }
    }

    private static bool FamilyMatches(FilterFamily family, bool isV6) =>
        family == FilterFamily.Both || family == (isV6 ? FilterFamily.V6 : FilterFamily.V4);

    private static bool Matches(FilterCondition condition, Packet packet) => condition switch
    {
        LoopbackCondition => packet.IsLoopback,
        RemoteRangeV4 r => !packet.IsV6 && packet.RemoteV4 >= r.Start && packet.RemoteV4 <= r.End,
        RemoteRangesV4 s => !packet.IsV6 && s.Contains(packet.RemoteV4),
        RemoteAddressNotV4 n => !packet.IsV6 && packet.RemoteV4 != n.Address,
        RemotePrefixV6 p => packet.IsV6 && p.Network.Contains(packet.RemoteV6!),
        RemotePortCondition p => p.NotEqual ? packet.RemotePort != p.Port : packet.RemotePort == p.Port,
        LocalPortRange p => packet.LocalPort >= p.Low && packet.LocalPort <= p.High,
        ProtocolCondition p => p.NotEqual ? packet.Protocol != p.Protocol : packet.Protocol == p.Protocol,
        LocalInterfaceCondition i => i.NotEqual ? packet.Luid != i.Luid : packet.Luid == i.Luid,
        AppIdCondition a => string.Equals(a.ExecutablePath, packet.AppPath, StringComparison.OrdinalIgnoreCase),
        LocalSystemUserCondition => packet.IsSystem,
        _ => throw new NotSupportedException(condition.GetType().Name),
    };

    private sealed record Packet(bool IsV6, uint RemoteV4, IPAddress? RemoteV6, byte Protocol, ushort RemotePort, ushort LocalPort, ulong Luid)
    {
        public bool IsLoopback { get; init; }

        public string AppPath { get; init; } = @"C:\app.exe";

        public bool IsSystem { get; init; }

        public static Packet V4(uint remote, byte protocol, ushort port, ulong luid) => new(false, remote, null, protocol, port, 50000, luid);

        public static Packet V6(string remote, byte protocol, ushort port, ulong luid, ushort localPort = 50000) =>
            new(true, 0, IPAddress.Parse(remote), protocol, port, localPort, luid);

        /// <summary>Клиент DHCP Windows - служба Dhcp в svchost.exe.</summary>
        public static Packet Dhcp(ulong luid) => new(false, Ipv4.Parse("192.168.1.1"), null, FilterPlanBuilder.ProtocolUdp, 67, 68, luid)
        {
            AppPath = FilterPlanBuilder.SvchostExecutablePath,
        };

        public static Packet Loopback() => new(false, Ipv4.Parse("127.0.0.1"), null, FilterPlanBuilder.ProtocolTcp, 53, 50000, 1) { IsLoopback = true };
    }
}
