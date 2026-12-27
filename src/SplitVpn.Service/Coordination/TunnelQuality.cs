using SplitVpn.Core.Ipc;

namespace SplitVpn.Service.Coordination;

internal sealed class TunnelQuality
{
    private readonly Queue<bool> _window = new();
    private bool _wasReachable;
    private int _consecutive;

    public TunnelQualityDto? Last { get; private set; }
    public bool Degraded => Last?.Degraded == true;

    public void Record(DateTimeOffset now, TimeSpan elapsed, bool connected, bool refused = false)
    {
        if (_window.Count == 20) { _window.Dequeue(); }
        _window.Enqueue(connected);
        _consecutive = connected ? 0 : _consecutive + 1;
        // Некоторые серверы всегда отвергают контрольную цель. Меняем приоритет только после
        // потери ранее подтверждённой доступности. Для возврата нужны две успешные пробы.
        _wasReachable |= connected;
        var degraded = Degraded ? !connected || Last!.ConsecutiveFailures > 0 : _wasReachable && _consecutive >= 3;
        Last = new(now, connected ? (int)Math.Clamp(elapsed.TotalMilliseconds, 1, int.MaxValue) : null,
            _window.Count, _window.Count(ok => !ok), _consecutive, refused, degraded);
    }
}
