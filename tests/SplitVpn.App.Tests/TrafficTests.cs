using System.Buffers.Binary;
using System.Net;
using SplitVpn.App.Services;
using SplitVpn.App.ViewModels;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.State;

namespace SplitVpn.App.Tests;

public sealed class TrafficTests
{
    [Fact]
    public async Task WindowsTable_FindsLocalTestSocketAndItsOwner()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var client = new System.Net.Sockets.TcpClient();
        var token = TestContext.Current.CancellationToken;
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        await client.ConnectAsync(IPAddress.Loopback, port, token);
        using var server = await listener.AcceptTcpClientAsync(token);
        var localPort = ((IPEndPoint)client.Client.LocalEndPoint!).Port;
        Assert.True(TcpSnapshot.Read().Exists(item => item.Socket.Pid == Environment.ProcessId
            && item.Socket.LocalPort == localPort && item.Socket.RemotePort == port && IPAddress.IsLoopback(item.Socket.Remote)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Table_OnlyEstablishedSocketsAndCorrectByteOrder(bool ipv6)
    {
        var width = ipv6 ? 56 : 24;
        var data = new byte[4 + 2 * width];
        data[0] = 2;
        var local = IPAddress.Parse(ipv6 ? "2001:db8::2" : "192.0.2.1");
        var remote = IPAddress.Parse(ipv6 ? "2001:db8::3" : "198.51.100.1");
        var row = data.AsSpan(4 + width);
        row[ipv6 ? 48 : 0] = 5;
        local.GetAddressBytes().CopyTo(row[(ipv6 ? 0 : 4)..]);
        remote.GetAddressBytes().CopyTo(row[(ipv6 ? 24 : 12)..]);
        BinaryPrimitives.WriteUInt16BigEndian(row[(ipv6 ? 20 : 8)..], 62381);
        BinaryPrimitives.WriteUInt16BigEndian(row[(ipv6 ? 44 : 16)..], 443);
        BinaryPrimitives.WriteInt32LittleEndian(row[(width - 4)..], 1701);
        var socket = Assert.Single(TcpSnapshot.Parse(data, ipv6));
        Assert.Equal(new TcpSocket(1701, local, 62381, remote, 443), socket);
        Assert.Throws<System.IO.InvalidDataException>(() => TcpSnapshot.Parse(data.AsSpan(..^1), ipv6));
        var traffic = Assert.Single(TrafficViewModel.BuildRows([(socket, "browser")], []));
        Assert.Equal(!ipv6, traffic.CanCheck);
        Assert.Equal("Не определён", traffic.Tunnel);
        Assert.Equal(ipv6 ? "[2001:db8::3]:443" : "198.51.100.1:443", traffic.Remote);
    }

    [Fact]
    public void TunnelMatch_RequiresUniqueConnectedAddress()
    {
        var socket = new TcpSocket(357, IPAddress.Parse("192.0.2.3"), 1001, IPAddress.Parse("198.51.100.1"), 443);
        var vpn = new TunnelStatusDto { State = ConnectionState.Connected, VpnAddress = "192.0.2.3", Name = "Офис" };
        string Route(params TunnelStatusDto[] tunnels) =>
            Assert.Single(TrafficViewModel.BuildRows([(socket, "browser")], tunnels)).Tunnel;
        Assert.Equal("Офис", Route(vpn));
        Assert.Equal("Не определён", Route(vpn with { State = ConnectionState.Disconnected }));
        Assert.Equal("Несколько туннелей", Route(vpn, vpn with { Name = "Второй" }));
    }

    [Fact]
    public void Quality_RefusalIsNotLatency()
    {
        var q = new TunnelQualityDto(DateTimeOffset.UtcNow, null, 4, 3, 3, true, true);
        Assert.Contains("отказ", Format.Quality(q));
        Assert.Contains("3 из 4", Format.Quality(q));
        Assert.DoesNotContain("мс", Format.Quality(q));
    }
}
