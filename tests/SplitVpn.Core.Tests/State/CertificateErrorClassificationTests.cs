using SplitVpn.Core.State;

namespace SplitVpn.Core.Tests.State;

/// <summary>
/// Ошибки проверки сертификата CryptoAPI, которые расшифровывает <see cref="ConnectionErrorGuide"/>: все они
/// «Ошибка сертификата VPN» без обычных быстрых повторов. Отказ по сертификату СЕРВЕРА служба повторяет редко
/// (IsServerCertificateRefusal): он бывает временным. Свой сертификат без пользователя не появится. Недоступная проверка отзыва (RevocationOffline)
/// тоже не повторяется сама по себе: служба даёт ей одну попытку отдельно, когда откроет адреса проверки.
/// </summary>
public sealed class CertificateErrorClassificationTests
{
    [Theory]
    [InlineData(ConnectionErrorGuide.RevocationOffline)]
    [InlineData(ConnectionErrorGuide.CertificateRevoked)]
    [InlineData(ConnectionErrorGuide.CertificateExpired)]
    [InlineData(ConnectionErrorGuide.UntrustedRoot)]
    [InlineData(ConnectionErrorGuide.NameMismatch)]
    [InlineData(ConnectionErrorGuide.WrongUsage)]
    public void CryptoApiCertificateErrors_AreCertificate_AndNotRetried(int code)
    {
        var info = RasErrorClassifier.Classify(code);

        Assert.Equal(ErrorCategory.Certificate, info.Category);
        Assert.False(info.Retryable);
        Assert.Contains(code, RasErrorClassifier.KnownCodes);
        Assert.True(RasErrorClassifier.IsServerCertificateRefusal(code));
    }

    [Theory]
    [InlineData(766)]
    [InlineData(781)]
    [InlineData(786)]
    [InlineData(798)]
    [InlineData(13806)]
    [InlineData(691)]
    [InlineData(809)]
    [InlineData(0)]
    public void ClientCertificateAndOtherErrors_AreNotServerRefusals(int code) =>
        Assert.False(RasErrorClassifier.IsServerCertificateRefusal(code));
}
