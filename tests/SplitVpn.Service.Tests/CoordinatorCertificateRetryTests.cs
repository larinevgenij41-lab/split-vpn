using System.Globalization;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.State;
using SplitVpn.Service.Coordination;

namespace SplitVpn.Service.Tests;

/// <summary>
/// Отказ по сертификату сервера: сервер не принят, но попытки продолжаются - редко, а после смены сети и пробуждения
/// раньше. Свой сертификат и пароль без пользователя не исправятся: там повторов нет.
/// </summary>
public sealed partial class CoordinatorTests
{
    private async Task<(Coordinator Coordinator, TunnelFacts Tunnel)> RefusedByCertificateAsync(int refusals = 1)
    {
        for (var i = 0; i < refusals; i++)
        {
            _world.Ras.Results.Enqueue(Failed(ConnectionErrorGuide.UntrustedRoot));
        }

        var coordinator = await StartAsync();
        await ConnectAsync(coordinator);
        return (coordinator, coordinator.Facts.Tunnels[_profile.Id]);
    }

    private async Task AdvanceTickAsync(Coordinator coordinator, TimeSpan time)
    {
        _world.Time.Advance(time);
        await TickAsync(coordinator);
    }

    [Fact]
    public async Task ServerCertificateRefusal_RetriesRarely_AndSuccessResets()
    {
        var (coordinator, tunnel) = await RefusedByCertificateAsync(refusals: 5);
        var second = TimeSpan.FromSeconds(1);
        var dials = 1;
        foreach (var minutes in new[] { 5, 10, 15, 15 })
        {
            Assert.Equal(ConnectionState.Error, coordinator.DeriveState());
            Assert.Equal(ErrorCategory.Certificate, coordinator.BuildStatus().ErrorCategory);
            var next = TimeZoneInfo.ConvertTime(_world.Time.GetUtcNow() + TimeSpan.FromMinutes(minutes), _world.Time.LocalTimeZone);
            Assert.EndsWith("Следующая попытка в " + next.ToString("HH:mm", CultureInfo.InvariantCulture), tunnel.LastErrorText, StringComparison.Ordinal);
            Assert.False(tunnel.IsUp);

            await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(minutes) - second);
            Assert.Equal(dials, _world.Ras.Dials);
            await AdvanceTickAsync(coordinator, second);
            Assert.Equal(++dials, _world.Ras.Dials);
        }

        await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(15));
        Assert.True(tunnel.Verified);
        Assert.Null(tunnel.LastErrorText);
        Assert.Equal(0, tunnel.CertificateRefusals);

        // Счёт начат заново: следующий отказ снова ждёт пять минут, а не пятнадцать.
        _world.Time.Advance(TunnelFacts.StableSession + second);
        _world.Ras.Results.Enqueue(Failed(ConnectionErrorGuide.UntrustedRoot));
        _world.Ras.Drop();
        await TickAsync(coordinator);
        await AdvanceTickAsync(coordinator, TimeSpan.FromSeconds(30));
        Assert.Equal(TimeSpan.FromMinutes(5), tunnel.CertificateRetryAt - tunnel.CertificateRefusedUtc);
    }

    [Theory]
    [InlineData(691)]
    [InlineData(798)]
    [InlineData(13806)]
    public async Task PasswordAndClientCertificate_StillStopRetries(int code)
    {
        _world.Ras.Results.Enqueue(Failed(code));
        var coordinator = await StartAsync();
        await ConnectAsync(coordinator);
        _world.Inventory.WiFiAddress = Ipv4.Parse("192.168.1.123");

        for (var i = 0; i < 4; i++)
        {
            await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(20));
        }

        Assert.Equal(1, _world.Ras.Dials);
        Assert.Null(coordinator.Facts.Tunnels[_profile.Id].CertificateRetryAt);
        Assert.Equal(ConnectionState.Error, coordinator.DeriveState());
    }

    /// <summary>Другая сеть (страница входа гостиницы осталась позади) - повтор сразу, если от отказа прошла минута.</summary>
    [Fact]
    public async Task NetworkChange_BringsRetryForward()
    {
        var (coordinator, tunnel) = await RefusedByCertificateAsync();
        await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(2));
        Assert.Equal(1, _world.Ras.Dials);

        _world.Inventory.WiFiAddress = Ipv4.Parse("192.168.1.123");
        await TickAsync(coordinator);

        Assert.Equal(2, _world.Ras.Dials);
        Assert.True(tunnel.Verified);
    }

    /// <summary>Wi-Fi мигает каждые несколько секунд: дозвонов не больше одного в минуту.</summary>
    [Fact]
    public async Task FlappingNetwork_DoesNotCauseDialStorm()
    {
        var (coordinator, _) = await RefusedByCertificateAsync(refusals: 100);

        for (var i = 0; i < 60; i++)
        {
            _world.Inventory.WiFiAddress = Ipv4.Parse("192.168.1.120") + (uint)(i % 2);
            await AdvanceTickAsync(coordinator, TimeSpan.FromSeconds(5));
        }

        // Пять минут мигания: первая попытка и не больше одной в минуту.
        Assert.InRange(_world.Ras.Dials, 3, 6);
    }

    [Fact]
    public async Task SystemResume_BringsCertificateRetryForward()
    {
        var (coordinator, tunnel) = await RefusedByCertificateAsync();
        await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(2));
        Assert.Equal(1, _world.Ras.Dials);

        coordinator.OnSystemResumed();
        _world.Time.Advance(Coordinator.NetworkChangeDebounce);
        await CompleteDialAsync(coordinator);

        Assert.Equal(2, _world.Ras.Dials);
        Assert.True(tunnel.Verified);
    }

    /// <summary>Положенный пользователем туннель повторов не делает, команда «Подключить» не ждёт срока.</summary>
    [Fact]
    public async Task PausedTunnel_DoesNotRetry_AndUserConnectDoesNotWait()
    {
        var (coordinator, _) = await RefusedByCertificateAsync();
        await PauseAsync(coordinator, _profile.Id, paused: true);
        await AdvanceTickAsync(coordinator, TimeSpan.FromMinutes(20));
        Assert.Equal(1, _world.Ras.Dials);

        await PauseAsync(coordinator, _profile.Id, paused: false);

        Assert.Equal(2, _world.Ras.Dials);
        Assert.Equal(ConnectionState.Connected, coordinator.DeriveState());
    }
}
