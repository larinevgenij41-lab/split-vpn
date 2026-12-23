using System.Text;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.OpenConnect;

namespace SplitVpn.Core.Tests.Ipc;

public sealed class HelperContractTests
{
    private const string Secret = "acSamlv2Token-secret-7f3c9";

    [Fact]
    public async Task CommandsAndEvents_RoundTripThroughFrames()
    {
        HelperCommand[] commands =
        [
            new StartCommand("https://avpn.example.org/", "Офис_SSO", "AnyConnect Windows 4.10.06090", true, null, "SplitVpn AC 1", null, null),
            new WebviewLoadCommand(Guid.NewGuid(), "https://avpn.example.org/+CSCOE+/saml_ac_login.html", [new SsoCookie("acSamlv2Token", Secret)]),
            new WebviewClosedCommand(Guid.NewGuid()),
            new FormReplyCommand(Guid.NewGuid(), new Dictionary<string, string> { ["group_list"] = "Офис_SSO" }, false),
            new ResolveReplyCommand("avpn.example.org", "198.51.100.10"),
            new ResolveReplyCommand("avpn.example.org", "198.51.100.10", ["198.51.100.10", "198.51.100.11"]),
            new StopCommand(),
        ];

        using var stream = new MemoryStream();
        foreach (var command in commands)
        {
            await FrameCodec.WriteAsync(stream, HelperContract.Serialize(command), TestContext.Current.CancellationToken);
        }

        stream.Position = 0;
        foreach (var expected in commands)
        {
            var payload = await FrameCodec.ReadAsync(stream, TestContext.Current.CancellationToken);
            var actual = HelperContract.TryDeserializeCommand(payload!);
            Assert.NotNull(actual);
            Assert.Equal(expected.GetType(), actual.GetType());
            Assert.Equal(HelperContract.Serialize(expected), HelperContract.Serialize(actual));
        }
    }

    [Fact]
    public void Events_RoundTrip()
    {
        var session = new SessionInfo
        {
            Address = "10.0.7.190",
            Netmask = "255.255.255.0",
            Mtu = 1230,
            Dns = ["10.0.16.21"],
            SplitDns = ["example.net", "local", "example.org", "office.example.org"],
            SplitIncludes = ["10.0.0.0/255.0.0.0", "213.180.193.247/255.255.255.255"],
            ProxyPac = "https://nexus.example.net/repository/repo/proxy.pac",
            SessionTimeoutSeconds = 36000,
            DtlsActive = true,
        };
        HelperEvent[] events =
        [
            new HelloEvent(HelperContract.Version, "v9.21"),
            new SsoOpenEvent(Guid.NewGuid(), "https://sso.example/adfs", "avpn.example.org"),
            new SsoResultEvent(Guid.NewGuid(), true, null),
            new AuthFormEvent(Guid.NewGuid(), null, "Please complete the authentication process", null,
                [new AuthFieldDto("group_list", "GROUP:", AuthFieldKind.Select, [new AuthChoiceDto("Офис_SSO", "Офис_SSO")], null)]),
            new ResolveHostEvent("avpn.example.org"),
            new EstablishedEvent(14918723521478656, "SplitVpn AC 1", session),
            new IpInfoChangedEvent(session),
            new StatsEvent(15290, 16714, true, 1326),
            new ReconnectingEvent("DPD"),
            new LogEvent("info", "CSTP connected"),
            new TerminatedEvent(TerminationKind.AuthRejected, "401"),
        ];

        foreach (var expected in events)
        {
            var actual = HelperContract.TryDeserializeEvent(HelperContract.Serialize(expected));
            Assert.NotNull(actual);
            Assert.Equal(Encoding.UTF8.GetString(HelperContract.Serialize(expected)), Encoding.UTF8.GetString(HelperContract.Serialize(actual)));
        }
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"type\":\"runShell\"}")]
    [InlineData("[]")]
    public void UnknownOrBrokenPayload_IsNull(string json)
    {
        Assert.Null(HelperContract.TryDeserializeCommand(Encoding.UTF8.GetBytes(json)));
        Assert.Null(HelperContract.TryDeserializeEvent(Encoding.UTF8.GetBytes(json)));
    }

    /// <summary>
    /// Пароль команды Start — массив символов, а на проводе та же JSON-строка, что у прежнего string: помощник прежней
    /// версии и новая служба понимают друг друга. Буфер кадра после Dispose затёрт.
    /// </summary>
    [Fact]
    public void StartPassword_IsWireCompatibleString_AndFrameBufferIsCleared()
    {
        var password = "пароль \"с\" \\кавычками\u0001".ToCharArray();
        var command = new StartCommand("https://x/", "g", "ua", true, null, "if", "user", password);
        var frame = HelperContract.SerializeToBuffer(command);
        var bytes = frame.Written.ToArray();

        Assert.Equal(HelperContract.Serialize(command), bytes);
        using (var document = System.Text.Json.JsonDocument.Parse(bytes))
        {
            Assert.Equal(new string(password), document.RootElement.GetProperty("password").GetString());
        }

        var parsed = Assert.IsType<StartCommand>(HelperContract.TryDeserializeCommand(bytes));
        Assert.Equal(password, parsed.Password);

        var written = System.Runtime.InteropServices.MemoryMarshal.TryGetArray(frame.Written, out var segment) ? segment.Array! : [];
        frame.Dispose();
        Assert.All(written, b => Assert.Equal(0, b));

        var legacy = Encoding.UTF8.GetBytes("{\"type\":\"start\",\"gatewayUrl\":\"https://x/\",\"group\":\"\",\"userAgent\":\"ua\",\"useDtls\":true,\"interfaceName\":\"if\",\"password\":null}");
        Assert.Null(Assert.IsType<StartCommand>(HelperContract.TryDeserializeCommand(legacy)).Password);
    }

    [Fact]
    public void LargeFrame_GrowsWithoutLosingData()
    {
        var command = new FormReplyCommand(Guid.NewGuid(), new Dictionary<string, string> { ["answer"] = new string('x', 10_000) }, false);
        using var frame = HelperContract.SerializeToBuffer(command);
        Assert.Equal(HelperContract.Serialize(command), frame.Written.ToArray());
    }

    [Fact]
    public void SecretCommands_DoNotExposeSecretsInToString()
    {
        Assert.DoesNotContain(Secret, new WebviewLoadCommand(Guid.NewGuid(), "https://x/", [new SsoCookie("acSamlv2Token", Secret)]).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, new StartCommand("https://x/", "", "ua", true, null, "if", "user", Secret.ToCharArray()).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, new FormReplyCommand(Guid.NewGuid(), new Dictionary<string, string> { ["password"] = Secret }, false).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, new SsoNavigationRequest(Guid.NewGuid(), Guid.NewGuid(), "https://x/", [new SsoCookie("t", Secret)]).ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, new SubmitAuthFormRequest(Guid.NewGuid(), Guid.NewGuid(), new Dictionary<string, string> { ["password"] = Secret }, false).ToString(), StringComparison.Ordinal);
        Assert.True(new SsoNavigationRequest(Guid.NewGuid(), Guid.NewGuid(), "https://x/", []).ContainsSecret);
    }

    [Theory]
    [InlineData("10.0.0.0/255.0.0.0", "10.0.0.0/8")]
    [InlineData("213.180.193.247/255.255.255.255", "213.180.193.247/32")]
    [InlineData("89.249.23.128/28", "89.249.23.128/28")]
    [InlineData("10.1.2.3/255.255.0.0", "10.1.0.0/16")]
    [InlineData("10.0.16.21", "10.0.16.21/32")]
    public void Routes_ParseFromLibraryFormat(string route, string expected)
    {
        Assert.Equal(Ipv4Cidr.Parse(expected), SessionInfo.ParseRoute(route));
    }

    [Theory]
    [InlineData("")]
    [InlineData("10.0.0.0/255.0.255.0")]
    [InlineData("10.0.0.0/33")]
    [InlineData("fd00::/8")]
    [InlineData("10.0.0.0/8/1")]
    public void Routes_RejectInvalid(string route)
    {
        Assert.Null(SessionInfo.ParseRoute(route));
    }

    [Fact]
    public void IncludeCidrs_SkipsGarbageAndDuplicates()
    {
        var session = new SessionInfo { SplitIncludes = ["10.0.0.0/255.0.0.0", "bogus", "10.0.0.0/8"], Dns = ["10.0.16.21", "x"] };

        Assert.Equal([Ipv4Cidr.Parse("10.0.0.0/8")], session.IncludeCidrs());
        Assert.Equal([Ipv4.Parse("10.0.16.21")], session.DnsAddresses());
    }

    /// <summary>Ревью круг 3, М14: loopback, 0.0.0.0, multicast и широковещание не считаются DNS шлюза.</summary>
    [Fact]
    public void DnsAddresses_DropLoopbackUnspecifiedAndMulticast()
    {
        var session = new SessionInfo { Dns = ["127.0.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", "10.0.16.21"] };

        Assert.Equal([Ipv4.Parse("10.0.16.21")], session.DnsAddresses());
    }

    /// <summary>Аудит ID75/76/21: новые поля контракта переносятся, событие без порта читается как прежде.</summary>
    [Fact]
    public void GatewayPortsAndDomain_RoundTrip_AndOldResolveEventStillParses()
    {
        var resolve = Assert.IsType<ResolveHostEvent>(HelperContract.TryDeserializeEvent(HelperContract.Serialize(new ResolveHostEvent("node2", 8443))));
        Assert.Equal(8443, resolve.Port);
        var old = Assert.IsType<ResolveHostEvent>(HelperContract.TryDeserializeEvent("""{"type":"resolveHost","host":"node2"}"""u8.ToArray()));
        Assert.Equal(0, old.Port);

        var session = new SessionInfo { Domain = "intra.example.org corp.example.org", DtlsPort = 4443 };
        var restored = Assert.IsType<IpInfoChangedEvent>(HelperContract.TryDeserializeEvent(HelperContract.Serialize(new IpInfoChangedEvent(session)))).Session;
        Assert.Equal(4443, restored.DtlsPort);
        Assert.Equal(["intra.example.org", "corp.example.org"], restored.DnsSuffixes());
        Assert.Equal(["office.example.org"], (restored with { SplitDns = ["office.example.org"] }).DnsSuffixes());
    }

    [Fact]
    public void TunnelStatus_CarriesSignInAndServerNetworks()
    {
        var status = new StatusDto
        {
            Tunnels =
            [
                new TunnelStatusDto
                {
                    Name = "Офис",
                    SignIn = new SignInPromptDto { Kind = SignInKind.Browser, Uri = "https://sso", GatewayHost = "avpn.example.org" },
                    ServerNetworks = new ServerNetworksDto { Networks = ["10.0.0.0/8"], Dns = ["10.0.16.21"], Mtu = 1230 },
                },
            ],
        };

        var restored = IpcSerializer.DeserializeResponse(IpcSerializer.SerializeResponse(IpcResponse.Success(status))).ResultAs<StatusDto>()!;

        Assert.Equal(SignInKind.Browser, restored.Tunnels[0].SignIn!.Kind);
        Assert.Equal(1230, restored.Tunnels[0].ServerNetworks!.Mtu);
    }
}
