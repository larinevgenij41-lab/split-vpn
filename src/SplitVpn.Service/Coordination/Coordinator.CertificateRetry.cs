using System.Globalization;
using SplitVpn.Core.State;

namespace SplitVpn.Service.Coordination;

/// <summary>
/// Повторы после отказа по сертификату сервера. Непроверенный сервер не принимается никогда, но сам отказ бывает
/// временным: чужой сертификат предъявила страница входа сети, сервер обновлял сертификат, был недоступен список отзыва.
/// Остановка навсегда оставляла бы компьютер за kill switch без связи до прихода пользователя, поэтому попытка
/// повторяется редко: сервер, чей сертификат действительно негоден, частых дозвонов не получает.
/// Только RAS: у AnyConnect новая попытка открыла бы окно входа, у «VPN поверх SSH» вместо сертификата закреплённый ключ.
/// </summary>
public sealed partial class Coordinator
{
    /// <summary>Паузы до повтора после первого, второго и каждого следующего отказа подряд.</summary>
    internal static readonly IReadOnlyList<TimeSpan> CertificateRetryDelays =
        [TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(10), TimeSpan.FromMinutes(15)];

    /// <summary>
    /// Смена сети и пробуждение ускоряют повтор, но не чаще раза в этот срок: мигающий Wi-Fi не должен превращаться в
    /// непрерывные дозвоны.
    /// </summary>
    internal static readonly TimeSpan CertificateRetryFloor = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Основная сеть, какой её видит сервер. Без DNS (его на адаптере меняет сама служба) и без других адаптеров:
    /// подъём и падение своих туннелей сменой сети не считаются, иначе дозвон сам вызывал бы следующий.
    /// </summary>
    private string? CertificateNetworkKey() => Facts.Primary is { } primary
        ? string.Create(CultureInfo.InvariantCulture, $"{primary.Luid}|{primary.DefaultGateway}|{string.Join(',', primary.Addresses.Order())}")
        : null;

    private static bool CertificateRetryDue(TunnelFacts tunnel, DateTimeOffset now) =>
        tunnel.BlockingError == ErrorCategory.Certificate && now >= tunnel.CertificateRetryAt;

    private void ScheduleCertificateRetry(TunnelFacts tunnel, DateTimeOffset now)
    {
        var delay = CertificateRetryDelays[Math.Min(tunnel.CertificateRefusals, CertificateRetryDelays.Count - 1)];
        tunnel.CertificateRefusals++;
        tunnel.CertificateRefusedUtc = now;
        tunnel.CertificateRefusalText = tunnel.LastErrorText;
        SetCertificateRetry(tunnel, now + delay);
    }

    /// <summary>Срок повтора и текст с ним: время местное, интерфейс показывает текст как есть.</summary>
    private void SetCertificateRetry(TunnelFacts tunnel, DateTimeOffset at)
    {
        tunnel.CertificateRetryAt = at;
        tunnel.LastErrorText = string.Create(CultureInfo.InvariantCulture,
            $"{tunnel.CertificateRefusalText}. Сервер не проверен, подключения к нему нет. Следующая попытка в {TimeZoneInfo.ConvertTime(at, _deps.Time.LocalTimeZone):HH:mm}");
    }

    /// <summary>
    /// Снимает остановку с туннелей, чей срок повтора подошёл. Другая основная сеть, её возвращение после пропажи и
    /// пробуждение компьютера приближают срок (не ближе <see cref="CertificateRetryFloor"/> от отказа). Вызывается из
    /// сверки после снимка сети: смена сети назначает её сама, подошедший срок - <see cref="DialDue"/>.
    /// </summary>
    private void ReleaseCertificateRetries(IEnumerable<TunnelFacts> tunnels, DateTimeOffset now)
    {
        var network = CertificateNetworkKey();
        foreach (var tunnel in tunnels.Where(t => t.BlockingError == ErrorCategory.Certificate && t.CertificateRetryAt is not null))
        {
            if (network is null)
            {
                tunnel.CertificateRefusalNetwork = null;
                continue;
            }

            if (tunnel.CertificateRefusalNetwork != network)
            {
                tunnel.CertificateRefusalNetwork = network;
                var soon = tunnel.CertificateRefusedUtc + CertificateRetryFloor;
                if (soon < tunnel.CertificateRetryAt)
                {
                    SetCertificateRetry(tunnel, soon);
                }
            }

            if (!tunnel.Paused && CertificateRetryDue(tunnel, now))
            {
                tunnel.CertificateRetryAt = null;
                tunnel.BlockingError = ErrorCategory.None;
                tunnel.NextDialAt = now;
            }
        }
    }
}
