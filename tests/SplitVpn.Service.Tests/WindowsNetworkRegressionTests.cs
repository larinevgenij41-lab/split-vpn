using System.Buffers.Binary;
using System.Net;
using System.Security.Principal;
using SplitVpn.Core.Dns;
using SplitVpn.Core.Net;
using SplitVpn.Windows.Dns;
using SplitVpn.Windows.Net;
using SplitVpn.Windows.SshTunnel;
using SplitVpn.Windows.Wfp;

namespace SplitVpn.Service.Tests;

public sealed class WindowsNetworkRegressionTests
{
    [Fact]
    public void WfpCanListFiltersBeforeProviderIsInstalled()
    {
        using var user = WindowsIdentity.GetCurrent();
        Assert.SkipUnless(new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator),
            "Для чтения фильтров WFP нужны права администратора.");

        using var engine = WfpEngine.Open(dynamicSession: true);
        var provider = WfpIdentity.Product with { ProviderKey = Guid.NewGuid() };
        Assert.Empty(WfpOps.ListFilters(engine, provider));
    }

    [Fact]
    public void SshHealthRequiresEstablishedFlowOfTheOwnedProcessToTheConfiguredPort()
    {
        var table = new byte[28];
        BinaryPrimitives.WriteInt32LittleEndian(table, 1);
        BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(4), 5);
        var address = Ipv4.Parse("203.0.113.11");
        BinaryPrimitives.WriteUInt32BigEndian(table.AsSpan(16), address);
        BinaryPrimitives.WriteUInt16BigEndian(table.AsSpan(20), 2222);
        BinaryPrimitives.WriteInt32LittleEndian(table.AsSpan(24), 343);
        Assert.True(SshTcpConnections.Find(table, 343, address, 2222));
        Assert.False(SshTcpConnections.Find(table, 344, address, 2222));
        Assert.False(SshTcpConnections.Find(table, 343, address, 22));
        Assert.Null(SshTcpConnections.Find(table.AsSpan(0, 18), 343, address, 2222));
    }

    [Fact]
    public void TruncatedAnswerRequiresOurTcpListenerEvenForSmallResponses()
    {
        var query = DnsMessage.BuildQuery(42, "vpn.example", DnsMessage.TypeA);
        var response = DnsMessage.BuildEmptyResponse(query);
        response[2] |= 2;
        Assert.Equal(2, DnsMessage.GetRcode(DnsProxyServer.FitUdp(query, response, tcpOurs: false)));
        Assert.True(DnsMessage.IsTruncated(DnsProxyServer.FitUdp(query, response)));
    }

    [Fact]
    public async Task UnsupportedOpcodeCannotReuseAStandardAnswer()
    {
        await using var server = new DnsProxyServer(IPAddress.Loopback, new DnsCache(TimeProvider.System));
        var query = DnsMessage.BuildQuery(41, "vpn.example", DnsMessage.TypeA);
        query[2] |= 0x10;
        var response = await server.HandleAsync(query, TestContext.Current.CancellationToken);
        Assert.NotNull(response);
        Assert.Equal(4, DnsMessage.GetRcode(response));
        Assert.Equal(0x10, response[2] & 0x78);
    }

    [Fact]
    public void FailedRouteSwitchPreservesOnlyPathsStillPermittedByThePlan()
    {
        var old = new RouteKey(Ipv4Cidr.Parse("198.51.100.11/32"), 0, 105);
        var subnet = old with { Destination = Ipv4Cidr.Parse("198.51.100.0/24") };
        Assert.True(RouteOps.StillPermitted(old, [subnet]));
        Assert.False(RouteOps.StillPermitted(old, [subnet with { InterfaceLuid = 301 }]));
    }

    [Fact]
    public void ReconcileKeepsOwnedHostRouteUntilItsReplacementIsAdded()
    {
        var old = new RouteKey(Ipv4Cidr.Parse("198.51.100.11/32"), 0, 105);
        var subnet = old with { Destination = Ipv4Cidr.Parse("198.51.100.0/24") };
        var snapshot = new[] { Marked(old) };
        HashSet<string> owned = [RouteOps.JournalKey(old)];
        var removed = new List<RouteKey>();
        uint Delete(RouteKey route)
        {
            removed.Add(route);
            return 0;
        }

        Assert.Equal(1, RouteOps.Reconcile([subnet], snapshot, owned, _ => 5, Delete).Failed);
        Assert.Empty(removed);
        Assert.Equal(1, RouteOps.Reconcile([subnet], snapshot, owned, _ => 0, Delete).Removed);
        Assert.Equal([old], removed);
    }

    [Fact]
    public void ReconcileRemovesOnlyMarkedRoutesInJournal()
    {
        var own = new RouteKey(Ipv4Cidr.Parse("198.51.100.11/32"), 0, 105);
        var foreign = new RouteKey(Ipv4Cidr.Parse("198.51.100.12/32"), 0, 105);
        var replaced = new RouteKey(Ipv4Cidr.Parse("198.51.100.13/32"), 0, 105);
        var snapshot = new[] { Marked(own), Marked(foreign), Marked(replaced) with { Protocol = 13 } };
        var removed = new List<RouteKey>();
        var result = RouteOps.Reconcile([], snapshot, [RouteOps.JournalKey(own), RouteOps.JournalKey(replaced)], _ => 0,
            route =>
            {
                removed.Add(route);
                return 0;
            });

        Assert.Equal(1, result.Removed);
        Assert.Equal([own], removed);
    }

    private static RouteEntry Marked(RouteKey route) => new(route.Destination, route.NextHop, route.InterfaceLuid, 1,
        RouteOps.MarkerMetric, 3); // MIB_IPPROTO_NETMGMT

    [Fact]
    public void HostsLoopbackIsAuthoritativeForBootstrap()
    {
        Assert.Equal([Ipv4.Parse("127.0.0.1")], HostsFile.Parse(["127.0.0.1 gateway.example"], "gateway.example"));
    }
}
