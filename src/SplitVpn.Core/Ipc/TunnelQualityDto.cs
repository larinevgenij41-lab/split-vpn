namespace SplitVpn.Core.Ipc;

/// <summary>Контрольные пробы за последнее окно сеанса. Один замер может включать несколько целей.</summary>
public sealed record TunnelQualityDto(DateTimeOffset CheckedUtc, int? ResponseMs, int Samples, int Failures,
    int ConsecutiveFailures, bool Refused, bool Degraded);
