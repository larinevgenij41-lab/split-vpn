using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;

namespace SplitVpn.Core.Tests.Protection;

public partial class FilterPlanTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TunnelRouteGuards_UseLargeAddressGroupOnlyForLiveTunnels(bool secondUp)
    {
        var inputs = Inputs(Tunnel, secondUp ? SecondTunnel : null);
        var runtime = FilterPlanBuilder.BuildRuntime(inputs);
        var addressFilters = FilterPlanBuilder.BuildDirect(inputs);

        Assert.DoesNotContain(runtime, f => f.Weight == FilterPlanBuilder.WeightRouteGuard);
        var tunnelGuards = addressFilters.Where(f => f.Weight == FilterPlanBuilder.WeightRouteGuard
            && f.Conditions.OfType<LocalInterfaceCondition>().Any(c => c.Luid == Tunnel || c.Luid == SecondTunnel)).ToList();
        var expected = inputs.Policy.RangesFor(TunnelA).Count + (secondUp ? inputs.Policy.RangesFor(TunnelB).Count : 0);
        Assert.Equal(expected, tunnelGuards.Count);
        Assert.All(tunnelGuards, f =>
        {
            Assert.Equal(FilterGroup.Direct, f.Group);
            Assert.Equal(FilterAction.Block, f.Action);
            Assert.True(Assert.Single(f.Conditions.OfType<LocalInterfaceCondition>()).NotEqual);
        });
        Assert.Equal(FilterAction.Block, Evaluate(All(inputs), Tcp(SecondNetwork, 443, Tunnel)));
        Assert.Equal(secondUp ? FilterAction.Permit : FilterAction.Block, Evaluate(All(inputs), Tcp(SecondNetwork, 443, SecondTunnel)));
    }

    [Fact]
    public void AddressRule_BlocksWrongLiveTunnelAndPhysicalInterface()
    {
        var filters = All(Inputs(Tunnel, SecondTunnel));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, WiFi)));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondNetwork, 443, SecondTunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Yandex, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(RemoteLan, 443, WiFi)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DirectDomain_OverridesDefaultTunnelAndUsesOnlyPrimary(bool secondUp)
    {
        var filters = All(Inputs(Tunnel, secondUp ? SecondTunnel : null, [new PinnedHost(Cloudflare, RouteTarget.Direct)]));
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, SecondTunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Udp(Cloudflare, 53, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 53, WiFi)));
    }

    /// <summary>
    /// Итерация 13: закрепление «напрямую» поверх ручного CIDR-правила в туннель (13.107.0.0/16 → второй туннель, приоритет
    /// «обычный») для публичного адреса решает приоритет: правило для домена принимается, только если его приоритет
    /// строго выше. При равном (с 0.21.3) адрес молча идёт по CIDR-правилу, при более низком - отказ с причиной. Прямого
    /// выхода нет в обоих случаях, в том числе пока туннель правила лежит.
    /// </summary>
    [Theory]
    [InlineData(false, RoutePriority.Low, false)]
    [InlineData(true, RoutePriority.Low, false)]
    [InlineData(false, RoutePriority.Normal, false)]
    [InlineData(true, RoutePriority.Normal, false)]
    [InlineData(false, RoutePriority.High, true)]
    [InlineData(true, RoutePriority.High, true)]
    public void DirectDomain_OverUserRuleIntoTunnel_FollowsPriority(bool secondUp, RoutePriority domainPriority, bool accepted)
    {
        var inputs = Inputs(Tunnel, secondUp ? SecondTunnel : null, [new PinnedHost(SecondNetwork, RouteTarget.Direct, domainPriority)]);
        var filters = All(inputs);

        if (accepted)
        {
            Assert.Single(inputs.Policy.Pins);
            Assert.Empty(inputs.Policy.RejectedPins);
            Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondNetwork, 443, WiFi)));
            Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, SecondTunnel)));
            return;
        }

        Assert.Empty(inputs.Policy.Pins);
        if (domainPriority == RoutePriority.Normal)
        {
            Assert.Empty(inputs.Policy.RejectedPins);
            Assert.Equal([SecondNetwork], inputs.Policy.IgnoredPins);
        }
        else
        {
            var rejected = Assert.Single(inputs.Policy.RejectedPins);
            Assert.Equal(SecondNetwork, rejected.Address);
            Assert.Contains("13.107.0.0/16 с более высоким приоритетом", rejected.Reason, StringComparison.Ordinal);
        }

        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, WiFi)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, Tunnel)));
        Assert.Equal(secondUp ? FilterAction.Permit : FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, SecondTunnel)));
    }

    /// <summary>CIDR-правило с таким же или более высоким приоритетом важнее правила «напрямую» для домена.</summary>
    [Theory]
    [InlineData(RoutePriority.Normal, RoutePriority.High, false)]
    [InlineData(RoutePriority.High, RoutePriority.High, false)]
    [InlineData(RoutePriority.Low, RoutePriority.Low, false)]
    [InlineData(RoutePriority.Normal, RoutePriority.Low, true)]
    public void DirectDomain_UnderUserRuleWithPriority(RoutePriority domainPriority, RoutePriority cidrPriority, bool accepted)
    {
        var inputs = Inputs(Tunnel, SecondTunnel, [new PinnedHost(Ipv4.Parse("104.16.1.1"), RouteTarget.Direct, domainPriority)],
            extraRules: [new UserRule(Ipv4Cidr.Parse("104.16.0.0/12"), RouteTarget.Tunnel(TunnelB), Priority: cidrPriority)]);

        Assert.Equal(accepted, inputs.Policy.Pins.Count == 1);
        Assert.Equal(domainPriority < cidrPriority, inputs.Policy.RejectedPins.Count == 1);
        Assert.Equal(domainPriority == cidrPriority, inputs.Policy.IgnoredPins.Count == 1);
        Assert.Equal(accepted ? Decision.Direct : Decision.Vpn, inputs.Policy.Classify(Ipv4.Parse("104.16.1.1")).Decision);
    }

    /// <summary>Обратный случай от приоритета не зависит: домен в туннель поверх CIDR-правила «напрямую» принимается.</summary>
    [Theory]
    [InlineData(RoutePriority.Low)]
    [InlineData(RoutePriority.Normal)]
    public void TunnelDomain_OverDirectUserRule_IsAcceptedAtAnyPriority(RoutePriority domainPriority)
    {
        var address = Ipv4.Parse("104.16.1.1");
        var inputs = Inputs(Tunnel, SecondTunnel, [new PinnedHost(address, RouteTarget.Tunnel(TunnelB), domainPriority)],
            extraRules: [new UserRule(Ipv4Cidr.Parse("104.16.0.0/12"), RouteTarget.Direct)]);

        Assert.Empty(inputs.Policy.RejectedPins);
        Assert.Equal(TunnelB, inputs.Policy.Classify(address).Tunnel);
    }

    /// <summary>
    /// Итерация 12: запрет пользователя сильнее закрепления по домену (ответ DNS выбирает сервер имён), а закрепление в
    /// туннель поверх правила в другой туннель по-прежнему действует и держит адрес только в своём туннеле.
    /// </summary>
    [Fact]
    public void UserBlock_WinsOverDomain_ButDomainOverridesOtherTunnelGuard()
    {
        var inputs = Inputs(Tunnel, SecondTunnel,
            [new PinnedHost(BlockedByRule, RouteTarget.Tunnel(TunnelA)), new PinnedHost(SecondNetwork, RouteTarget.Tunnel(TunnelA))]);
        var filters = All(inputs);
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(BlockedByRule, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(BlockedByRule, 443, WiFi)));
        Assert.Equal(Decision.Block, inputs.Policy.Classify(BlockedByRule).Decision);
        Assert.Equal(FilterAction.Permit, Evaluate(filters, Tcp(SecondNetwork, 443, Tunnel)));
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(SecondNetwork, 443, SecondTunnel)));
    }

    [Fact]
    public void DirectDomain_StillObeysBlockAllOnOutage()
    {
        var inputs = Inputs(null, null, [new PinnedHost(Cloudflare, RouteTarget.Direct)]);
        var filters = All(inputs with { OutageMode = OutageMode.BlockAllPublic });
        Assert.Equal(FilterAction.Block, Evaluate(filters, Tcp(Cloudflare, 443, WiFi)));
    }
}
