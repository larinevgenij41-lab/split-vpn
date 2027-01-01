using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Service.Coordination;
using SplitVpn.Service.Diagnostics;
using SplitVpn.Windows.Operations;
using SplitVpn.Windows.Ras;
using static Windows.Win32.NetworkManagement.Rras.RASCONNSTATE;

namespace SplitVpn.Service.Tests;

public sealed partial class CoordinatorTests
{
    [Theory]
    [InlineData(VpnProtocol.L2tpIpsec, 30)]
    [InlineData(VpnProtocol.Sstp, 60)]
    [InlineData(VpnProtocol.Ikev2, 60)]
    [InlineData(VpnProtocol.Pptp, 60)]
    public void RasTimeout_IsProtocolSpecific(VpnProtocol protocol, int seconds) =>
        Assert.Equal(TimeSpan.FromSeconds(seconds), SystemRasOps.DialTimeout(protocol));

    [Fact]
    public void RasTimeout_CapturesLastStageBeforeHangUp()
    {
        var progress = new RasDialProgress(VpnProtocol.L2tpIpsec, TimeSpan.FromSeconds(30));
        Assert.Contains("предыдущего соединения", progress.TimedOut(cleaningUp: true).ErrorText, StringComparison.Ordinal);
        Assert.Contains("первого ответа", progress.TimedOut().ErrorText, StringComparison.Ordinal);
        progress.Observe(RASCS_OpenPort);
        progress.Observe(RASCS_ConnectDevice);
        var result = progress.TimedOut();
        progress.Observe(RASCS_Disconnected);

        Assert.Equal(1460u, result.ErrorCode);
        Assert.Contains("30 с", result.FailureDetail, StringComparison.Ordinal);
        Assert.Contains("согласование IPsec", result.FailureDetail, StringComparison.Ordinal);
        Assert.DoesNotContain("код 0", result.FailureDetail, StringComparison.Ordinal);
        Assert.Contains("0@", result.TimeoutTrace, StringComparison.Ordinal);
        Assert.Contains("2@", result.TimeoutTrace, StringComparison.Ordinal);
        Assert.DoesNotContain("8193", result.TimeoutTrace, StringComparison.Ordinal);
        Assert.Contains("код 691", new RasDialResult(false, null, 691, "Отказ").FailureDetail, StringComparison.Ordinal);
        Assert.Equal("Сбой", new RasDialResult(false, null, 0, "Сбой").FailureDetail);
    }

    [Fact]
    public void RasTimeout_BoundsHistoryAndPreservesLastState()
    {
        var progress = new RasDialProgress(VpnProtocol.L2tpIpsec, TimeSpan.FromSeconds(30));
        for (var i = 0; i < 1000; i++)
        {
            progress.Observe(RASCS_AuthNotify);
            progress.Observe(RASCS_Authenticate);
        }

        var result = progress.TimedOut();
        Assert.Contains("проверка учётных данных", result.FailureDetail, StringComparison.Ordinal);
        Assert.DoesNotContain("согласование IPsec", result.FailureDetail, StringComparison.Ordinal);
        Assert.True(result.TimeoutTrace!.Length < 512);
        progress.Observe(RASCS_ApplySettings);
        Assert.Contains("сетевых параметров", progress.TimedOut().FailureDetail, StringComparison.Ordinal);
    }

    [Fact]
    public void IkeEvents_OnlyMatchTheRemoteIpv4Address()
    {
        uint[] servers = [Ipv4.Parse("192.0.2.10")];
        byte[] peer = [2, 0, 0x11, 0x94, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0];
        Assert.True(IkeDialDiagnostics.Matches(peer, servers));
        peer[2] = peer[3] = 0;
        Assert.True(IkeDialDiagnostics.Matches(peer, servers));
        Assert.False(IkeDialDiagnostics.Matches(peer.AsSpan(0, 7), servers));
        Assert.False(IkeDialDiagnostics.Matches(peer, [Ipv4.Parse("192.0.2.11")]));
        peer[0] = 23;
        Assert.False(IkeDialDiagnostics.Matches(peer, servers));
    }

    private static RasDialResult L2tpTimeout()
    {
        var progress = new RasDialProgress(VpnProtocol.L2tpIpsec, TimeSpan.FromSeconds(30));
        progress.Observe(RASCS_ConnectDevice);
        return progress.TimedOut();
    }

    [Fact]
    public async Task RepeatTimeout_AutomaticallyReportsBothDials_AndStillReconnects()
    {
        SaveSettings(Settings() with { Profiles = [_profile with { Protocol = VpnProtocol.L2tpIpsec, Server = "203.0.113.10" }] });
        _world.Secrets.Save(_profile.Id, "test-key", SecretKind.PreSharedKey);
        var log = new WarningLog();
        _world.Logger = log;
        var requested = new TaskCompletionSource<IReadOnlyList<uint>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var coordinator = new Coordinator(_world.Dependencies() with
        {
            ReadIkeEvents = (_, _, servers) =>
            {
                requested.TrySetResult(servers);
                throw new UnauthorizedAccessException();
            },
        });
        await coordinator.StartupAsync(CancellationToken.None);
        _world.Ras.Results.Enqueue(L2tpTimeout());
        _world.Ras.Results.Enqueue(L2tpTimeout());
        await ConnectAsync(coordinator);

        var status = coordinator.BuildStatus();
        Assert.Contains("согласование IPsec", status.ErrorText, StringComparison.Ordinal);
        Assert.Equal(1460, status.ErrorCode);
        Assert.Equal(0, log.Count("Повторный тайм-аут RAS"));
        Assert.False(requested.Task.IsCompleted);

        _world.Time.Advance(TimeSpan.FromSeconds(5));
        await TickAsync(coordinator);
        var servers = await requested.Task.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.Contains(FakeWorld.Server, servers);
        Assert.Equal(1, log.Count("Повторный тайм-аут RAS"));
        Assert.Equal(1, log.Count("Вторая:"));
        Assert.Equal(0, log.Count("test-key"));
        Assert.True(coordinator.BuildStatus().ProtectionActive);

        _world.Time.Advance(TimeSpan.FromSeconds(10));
        await TickAsync(coordinator);
        Assert.Equal(ConnectionState.Connected, coordinator.DeriveState());
        Assert.Equal(0, coordinator.Facts.Tunnels[_profile.Id].ConsecutiveDialTimeouts);
    }

    [Fact]
    public async Task TimeoutSeries_IsPerTunnelAndResetsOnOtherErrorsAndManualRetry()
    {
        var log = new WarningLog();
        _world.Logger = log;
        var coordinator = await StartAsync();
        var first = new TunnelFacts(Guid.NewGuid(), "first");
        var second = new TunnelFacts(Guid.NewGuid(), "second");
        coordinator.RecordDialTimeout(first, L2tpTimeout());
        coordinator.RecordDialTimeout(second, L2tpTimeout());
        coordinator.RecordDialTimeout(first, new RasDialResult(false, null, 809, "сбой"));
        coordinator.RecordDialTimeout(first, L2tpTimeout());
        second.ResetRetries();
        coordinator.RecordDialTimeout(second, L2tpTimeout());
        Assert.Equal(0, log.Count("Повторный тайм-аут RAS"));
        coordinator.RecordDialTimeout(first, L2tpTimeout());
        coordinator.RecordDialTimeout(first, L2tpTimeout());
        Assert.Equal(1, log.Count("Повторный тайм-аут RAS"));
    }

    [Fact]
    public async Task ProfileTest_ReportsStageWithoutZeroCode()
    {
        _world.Ras.Results.Enqueue(L2tpTimeout());
        var coordinator = await StartAsync();
        var response = await coordinator.BeginProfileTest(_profile.Id);
        var result = response.ResultAs<ProfileTestDto>()!;
        Assert.False(result.Success);
        Assert.Contains("согласование IPsec", result.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("код 0", result.Text, StringComparison.Ordinal);
    }
}
