using System.Globalization;
using System.Security.Cryptography;
using SplitVpn.Core.Net;

namespace SplitVpn.Core.Settings;

/// <summary>Публичная часть профиля. Закрытый ключ передаётся в хранилище отдельно.</summary>
public sealed record WireGuardSettings(string Address, string PublicKey, string Dns = "", int KeepAlive = 0, int Mtu = 1420)
{
    internal bool Valid => ValidIp(Address) && ValidKey(PublicKey) && KeepAlive is >= 0 and <= 65535
        && Mtu is >= 1280 and <= 1500 && (Dns == "" || (Dns?.Split(',') is { Length: <= 4 } servers && servers.All(ValidIp)));

    private static bool ValidIp(string? text) => Ipv4.TryParse(text, out var ip) && Ipv4.Format(ip) == text
        && ip >> 24 is > 0 and < 224 and not 127;

    public static bool ValidKey(string? value)
    {
        Span<byte> buffer = stackalloc byte[32];
        try
        {
            return value is { Length: 44 } && Convert.TryFromBase64String(value, buffer, out var size)
                && size == 32 && buffer.ContainsAnyExcept((byte)0);
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    public const int MaxLength = 32768;

    public static ConnectionProfile Import(string text, string name, out string privateKey)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length > MaxLength) throw new InvalidDataException("Файл WireGuard слишком большой.");
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var section = 0;
        foreach (var raw in text.AsSpan().EnumerateLines())
        {
            var comment = raw.IndexOf('#');
            var line = (comment < 0 ? raw : raw[..comment]).Trim();
            if (line.IsEmpty) continue;
            if (section == 0 && line.Equals("[Interface]", StringComparison.OrdinalIgnoreCase)) { section++; continue; }
            if (section == 1 && line.Equals("[Peer]", StringComparison.OrdinalIgnoreCase)) { section++; continue; }
            var split = line.IndexOf('=');
            if (split <= 0) throw new InvalidDataException("Нужны одна секция [Interface] и одна [Peer].");
            var key = line[..split].Trim().ToString().ToUpperInvariant();
            var value = line[(split + 1)..].Trim().ToString();
            if (value.Length == 0 || !(section == 1 && key is "ADDRESS" or "PRIVATEKEY" or "DNS" or "MTU"
                || section == 2 && key is "PUBLICKEY" or "ENDPOINT" or "ALLOWEDIPS" or "PERSISTENTKEEPALIVE")
                || !fields.TryAdd(key, value))
                throw new InvalidDataException("Пустой, повторный или неподдерживаемый параметр WireGuard. PSK и команды оболочки не поддерживаются.");
        }

        if (fields.GetValueOrDefault("AllowedIPs") != "0.0.0.0/0")
            throw new InvalidDataException("Нужен AllowedIPs = 0.0.0.0/0. Раздельная маршрутизация задаётся в SplitVpn.");
        var address = fields.GetValueOrDefault("Address", "").Split('/');
        if (address.Length != 2 || !int.TryParse(address[1], NumberStyles.None, CultureInfo.InvariantCulture, out var bits) || bits is < 1 or > 32)
            throw new InvalidDataException("Укажите один IPv4-адрес с длиной префикса.");
        var dns = string.Join(',', fields.GetValueOrDefault("DNS", "").Split(',', StringSplitOptions.TrimEntries));
        var wg = new WireGuardSettings(address[0], fields.GetValueOrDefault("PublicKey", ""), dns,
            Number("PersistentKeepalive", 0), Number("MTU", 1420));
        var server = fields.GetValueOrDefault("Endpoint", "");
        if (!wg.Valid || !ValidKey(fields.GetValueOrDefault("PrivateKey")) || wg.PublicKey == fields["PrivateKey"]
            || !server.Contains(':', StringComparison.Ordinal)
            || !VpnProtocols.TryParseServer(server, VpnProtocol.WireGuard, out _))
            throw new InvalidDataException("Проверьте ключи WireGuard, Endpoint с портом, адрес IPv4, DNS (до четырёх IPv4), MTU (1280–1500) и PersistentKeepalive.");
        privateKey = fields["PrivateKey"];
        return new ConnectionProfile { Name = name, Server = server, Protocol = VpnProtocol.WireGuard,
            AuthMethod = AuthMethod.WireGuardKey, WireGuard = wg, Role = ProfileRole.Off };

        int Number(string key, int fallback) => !fields.TryGetValue(key, out var value) ? fallback
            : int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var result) ? result : -1;
    }
}
