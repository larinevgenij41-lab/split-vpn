using System.Text.Json;
using SplitVpn.Core.Net;
using SplitVpn.Core.Settings;
using SplitVpn.Core.SshTunnel;

namespace SplitVpn.Core.Tests.Settings;

public sealed class WireGuardTests
{
    private static readonly string Key = Convert.ToBase64String(Enumerable.Repeat((byte)17, 32).ToArray());
    private static readonly string Config = $"""
        [Interface]
        PrivateKey = {Key}
        Address = 10.8.0.3/24
        DNS = 10.8.0.1, 1.1.1.1
        [Peer]
        Endpoint = 192.0.2.12:51820
        PublicKey = {Convert.ToBase64String(Enumerable.Repeat((byte)21, 32).ToArray())}
        AllowedIPs = 0.0.0.0/0
        PersistentKeepalive = 25
        """;

    [Fact]
    public void WireGuard_ImportKeepsKeyOutOfProfileAndRoutesBothProtocols()
    {
        var profile = WireGuardSettings.Import(Config, "test", out var key);
        Assert.Equal(Key, key);
        Assert.DoesNotContain(Key, JsonSerializer.Serialize(profile), StringComparison.Ordinal);
        Assert.Equal(ProfileRole.Off, profile.Role);
        Assert.Empty(VpnProtocols.ValidateAuthentication(profile));
        Assert.True(VpnProtocols.Supports(profile.Protocol, profile.AuthMethod));
        Assert.Equal("10.8.0.1,1.1.1.1", profile.WireGuard!.Dns);
        var buffer = new byte[SingBoxConfig.BufferSize(key.Length)];
        var length = SingBoxConfig.Write(buffer, new SingBoxParameters
        {
            WireGuard = profile.WireGuard, InterfaceName = "test", Server = Ipv4.Parse("192.0.2.12"),
            Port = 51820, User = "", HostKey = new("", ""), DnsServers = [Ipv4.Parse("10.8.0.1")],
        }, key);
        using var json = JsonDocument.Parse(buffer.AsMemory(0, length));
        var endpoint = json.RootElement.GetProperty("endpoints")[0];
        Assert.Equal("wireguard", endpoint.GetProperty("type").GetString());
        Assert.Equal(key, endpoint.GetProperty("private_key").GetString());
        Assert.Equal(25, endpoint.GetProperty("peers")[0].GetProperty("persistent_keepalive_interval").GetInt32());
        var route = json.RootElement.GetProperty("route");
        Assert.Equal("wg", route.GetProperty("final").GetString());
        var dns = route.GetProperty("rules")[0];
        Assert.False(dns.TryGetProperty("network", out _)); // UDP и TCP
        Assert.Equal(53, dns.GetProperty("port").GetInt32());
        Assert.Equal("10.8.0.1", dns.GetProperty("override_address").GetString());
        Assert.Equal("wg", dns.GetProperty("outbound").GetString());
        Assert.Equal("reject", route.GetProperty("rules")[1].GetProperty("action").GetString());
    }

    [Theory]
    [InlineData("0.0.0.0/0", "10.0.0.0/8")]
    [InlineData("10.8.0.3/24", "fd00::1/64")]
    [InlineData("192.0.2.12:51820", "192.0.2.12")]
    [InlineData("10.8.0.1, 1.1.1.1", "127.0.0.1")]
    public void WireGuard_InvalidFieldIsRejected(string from, string to)
    {
        Assert.Throws<InvalidDataException>(() => WireGuardSettings.Import(Config.Replace(from, to, StringComparison.Ordinal), "test", out _));
    }

    [Theory]
    [InlineData("AllowedIPs = 10.0.0.0/8")]
    [InlineData("PostUp = echo")]
    [InlineData("[Peer]")]
    [InlineData("PresharedKey = secret")]
    [InlineData("Endpoint = [::1]:1234")]
    public void WireGuard_RejectsAmbiguousOrUnsupportedImport(string field)
    {
        var error = Assert.Throws<InvalidDataException>(() => WireGuardSettings.Import(Config + "\n" + field, "test", out _));
        Assert.DoesNotContain(Key, error.Message, StringComparison.Ordinal);
    }
}
