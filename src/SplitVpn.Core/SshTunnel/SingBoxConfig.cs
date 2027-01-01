using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using SplitVpn.Core.Net;

namespace SplitVpn.Core.SshTunnel;

/// <summary>Параметры одного запуска движка «VPN поверх SSH».</summary>
public sealed record SingBoxParameters
{
    public required string InterfaceName { get; init; }

    /// <summary>Адрес сервера SSH: всегда IP, имя разрешает служба. Один адрес - тот же, что в фильтрах защиты.</summary>
    public required uint Server { get; init; }

    public required ushort Port { get; init; }

    public required string User { get; init; }

    public Settings.WireGuardSettings? WireGuard { get; init; }

    public required SshHostKey HostKey { get; init; }

    public uint TunAddress { get; init; } = SshTunnelDefaults.TunAddress;

    public int Mtu { get; init; } = SshTunnelDefaults.Mtu;

    /// <summary>
    /// Серверы DNS за туннелем. Служба обращается к ним по служебным адресам туннеля
    /// (<see cref="SshTunnelDefaults.DnsAddress"/>), движок подменяет служебный адрес настоящим. Так запрос идёт
    /// в туннель, даже когда настоящий адрес сервера DNS правилами маршрутизации направлен в другое место.
    /// </summary>
    public IReadOnlyList<uint> DnsServers { get; init; } = [];

    /// <summary>
    /// Подробный вывод движка: включается вместе с подробным журналом службы. В нём есть адреса назначения
    /// соединений, поэтому в обычном режиме движок пишет только предупреждения и ошибки.
    /// </summary>
    public bool VerboseLog { get; init; }
}

public static class SshTunnelDefaults
{
    /// <summary>
    /// Адрес адаптера туннеля. Конец 198.18.0.0/15 (диапазон для стендов): начало этого диапазона другие
    /// программы занимают под подставные адреса DNS.
    /// </summary>
    public static readonly uint TunAddress = Ipv4.Parse("198.19.255.1");

    public const int Mtu = 9000;

    /// <summary>Сколько серверов DNS получает служебные адреса туннеля.</summary>
    public const int MaxDnsServers = 4;

    /// <summary>
    /// Служебный адрес сервера DNS с этим номером: соседи адреса адаптера. За пределами компьютера они не
    /// существуют, маршрут на них служба ставит только в адаптер туннеля.
    /// </summary>
    public static uint DnsAddress(int index) => TunAddress + 1 + (uint)index;

    public const string InterfacePrefix = "SplitVpn SSH ";

    /// <summary>Имя адаптера постоянно для профиля, как у AnyConnect.</summary>
    public static string InterfaceName(Guid profileId) => InterfacePrefix + profileId.ToString("N")[..8];
}

/// <summary>
/// Настройки движка для одного туннеля SSH или WireGuard. Маршруты, DNS и защита остаются у службы
/// (auto_route выключен). Прямого выхода в настройках нет.
/// </summary>
public static class SingBoxConfig
{
    private static readonly JsonWriterOptions s_options = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// Пишет настройки в UTF-8 в готовый массив и возвращает их длину. Ключ попадает только в этот массив:
    /// промежуточных строк нет, вызывающий затирает массив после передачи движку.
    /// </summary>
    public static int Write(byte[] destination, SingBoxParameters parameters, ReadOnlySpan<char> privateKey)
    {
        ArgumentNullException.ThrowIfNull(destination);
        ArgumentNullException.ThrowIfNull(parameters);
        var buffer = new FixedBuffer(destination);
        using (var json = new Utf8JsonWriter(buffer, s_options))
        {
            json.WriteStartObject();

            // Уровень warn всегда: на info движок пишет адрес каждого соединения, то есть историю посещений.
            json.WriteStartObject("log");
            json.WriteString("level", parameters.VerboseLog ? "debug" : "warn");
            json.WriteBoolean("timestamp", false);
            json.WriteEndObject();

            json.WriteStartArray("inbounds");
            json.WriteStartObject();
            json.WriteString("type", "tun");
            json.WriteString("tag", "tun-in");
            json.WriteString("interface_name", parameters.InterfaceName);
            json.WriteStartArray("address");
            json.WriteStringValue(Ipv4.Format(parameters.TunAddress) + "/32");
            json.WriteEndArray();
            json.WriteNumber("mtu", parameters.Mtu);
            json.WriteBoolean("auto_route", false);
            json.WriteString("stack", "gvisor");
            json.WriteEndObject();
            json.WriteEndArray();

            if (parameters.WireGuard is { } wg)
            {
                json.WriteStartArray("endpoints");
                json.WriteStartObject();
                json.WriteString("type", "wireguard");
                json.WriteString("tag", "wg");
                json.WriteBoolean("system", false);
                json.WriteNumber("mtu", wg.Mtu);
                json.WriteStartArray("address");
                json.WriteStringValue(wg.Address + "/32");
                json.WriteEndArray();
                WritePrivateKey(json, privateKey);
                json.WriteStartArray("peers");
                json.WriteStartObject();
                json.WriteString("address", Ipv4.Format(parameters.Server));
                json.WriteNumber("port", parameters.Port);
                json.WriteString("public_key", wg.PublicKey);
                json.WriteNumber("persistent_keepalive_interval", wg.KeepAlive);
                json.WriteStartArray("allowed_ips");
                json.WriteStringValue("0.0.0.0/0");
                json.WriteEndArray();
                json.WriteEndObject();
                json.WriteEndArray();
                json.WriteEndObject();
                json.WriteEndArray();
            }
            else
            {
                json.WriteStartArray("outbounds");
                json.WriteStartObject();
                json.WriteString("type", "ssh");
                json.WriteString("tag", "ssh");
                json.WriteString("server", Ipv4.Format(parameters.Server));
                json.WriteNumber("server_port", parameters.Port);
                json.WriteString("user", parameters.User);
                WritePrivateKey(json, privateKey);
                json.WriteStartArray("host_key");
                json.WriteStringValue(parameters.HostKey.Text);
                json.WriteEndArray();
                json.WriteStartArray("host_key_algorithms");
                foreach (var algorithm in parameters.HostKey.Algorithms)
                {
                    json.WriteStringValue(algorithm);
                }

                json.WriteEndArray();
                json.WriteEndObject();
                json.WriteEndArray();

            }
            var outbound = parameters.WireGuard is null ? "ssh" : "wg";
            // UDP через SSH не передаётся: отказ сразу, без перехода в молчаливое отбрасывание (no_drop),
            // чтобы программы не ждали ответа.
            json.WriteStartObject("route");
            json.WriteStartArray("rules");
            for (var i = 0; i < Math.Min(parameters.DnsServers.Count, SshTunnelDefaults.MaxDnsServers); i++)
            {
                // Только DNS на служебном адресе перенаправляется настоящему серверу через выбранный туннель.
                json.WriteStartObject();
                json.WriteStartArray("ip_cidr");
                json.WriteStringValue(Ipv4.Format(SshTunnelDefaults.DnsAddress(i)) + "/32");
                json.WriteEndArray();
                if (parameters.WireGuard is null) json.WriteString("network", "tcp");
                json.WriteNumber("port", 53);
                json.WriteString("action", "route");
                json.WriteString("outbound", outbound);
                json.WriteString("override_address", Ipv4.Format(parameters.DnsServers[i]));
                json.WriteEndObject();
            }

            if (parameters.DnsServers.Count > 0)
            {
                json.WriteStartObject();
                json.WriteStartArray("ip_cidr");
                for (var i = 0; i < Math.Min(parameters.DnsServers.Count, SshTunnelDefaults.MaxDnsServers); i++)
                {
                    json.WriteStringValue(Ipv4.Format(SshTunnelDefaults.DnsAddress(i)) + "/32");
                }
                json.WriteEndArray();
                json.WriteString("action", "reject");
                json.WriteBoolean("no_drop", true);
                json.WriteEndObject();
            }

            if (parameters.WireGuard is null)
            {
                json.WriteStartObject();
                json.WriteString("network", "udp");
                json.WriteString("action", "reject");
                json.WriteBoolean("no_drop", true);
                json.WriteEndObject();
            }
            json.WriteEndArray();
            json.WriteString("final", outbound);
            json.WriteEndObject();

            json.WriteEndObject();
        }

        return buffer.Written;
    }

    /// <summary>
    /// Ключ экранируется в собственный массив и пишется как готовое значение: WriteString экранирует его во
    /// временный буфер из ArrayPool и оставляет там копию ключа. Свой массив затирается сразу после записи.
    /// </summary>
    private static void WritePrivateKey(Utf8JsonWriter json, ReadOnlySpan<char> privateKey)
    {
        var escaped = new byte[EscapedLength(privateKey)];
        try
        {
            Escape(privateKey, escaped);
            json.WritePropertyName("private_key");
            json.WriteRawValue(escaped, skipInputValidation: true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(escaped);
        }
    }

    /// <summary>Длина строки JSON в кавычках, которую даёт <see cref="Escape"/>.</summary>
    internal static int EscapedLength(ReadOnlySpan<char> value)
    {
        var length = 2;
        foreach (var c in value)
        {
            length = checked(length + (ShortEscape(c) != '\0' ? 2 : c is < ' ' or > '~' ? 6 : 1));
        }

        return length;
    }

    /// <summary>
    /// Строка JSON в кавычках: кавычка, обратная косая и управляющие символы экранируются, всё вне печатного
    /// ASCII пишется как \uXXXX по кодовым единицам UTF-16 (пара суррогатов остаётся парой). Результат всегда
    /// корректный JSON и получается без промежуточного перекодирования в UTF-8.
    /// </summary>
    internal static void Escape(ReadOnlySpan<char> value, Span<byte> destination)
    {
        const string Hex = "0123456789abcdef";
        var at = 0;
        destination[at++] = (byte)'"';
        foreach (var c in value)
        {
            if (ShortEscape(c) is var simple && simple != '\0')
            {
                destination[at++] = (byte)'\\';
                destination[at++] = (byte)simple;
            }
            else if (c is < ' ' or > '~')
            {
                destination[at++] = (byte)'\\';
                destination[at++] = (byte)'u';
                destination[at++] = (byte)Hex[(c >> 12) & 0xF];
                destination[at++] = (byte)Hex[(c >> 8) & 0xF];
                destination[at++] = (byte)Hex[(c >> 4) & 0xF];
                destination[at++] = (byte)Hex[c & 0xF];
            }
            else
            {
                destination[at++] = (byte)c;
            }
        }

        destination[at] = (byte)'"';
    }

    /// <summary>Буква короткого экранирования JSON или '\0', если у символа его нет.</summary>
    private static char ShortEscape(char c) => c switch
    {
        '"' => '"',
        '\\' => '\\',
        '\n' => 'n',
        '\r' => 'r',
        '\t' => 't',
        '\b' => 'b',
        '\f' => 'f',
        _ => '\0',
    };

    /// <summary>
    /// Размер массива: ключ устройства с худшим экранированием (6 байт на знак), ключ сервера с запасом
    /// Utf8JsonWriter (под строку он резервирует втрое больше её длины - худший случай перекодирования UTF-16 в
    /// UTF-8) и постоянная часть с именем пользователя. Ключ сервера, который принимает <see cref="SshHostKey.TryParse"/>,
    /// помещается при любом размере: RSA 16384 бит - 2,8 тыс. знаков base64.
    /// </summary>
    public static int BufferSize(int privateKeyChars) => checked(privateKeyChars * 6 + HostKeyReserve + 4096);

    /// <summary>Запас под ключ сервера и его кавычки в настройках.</summary>
    private const int HostKeyReserve = SshHostKey.MaxTextChars * 3 + 16;

    /// <summary>Запись в один заранее выделенный массив: растущий буфер оставлял бы в памяти копии ключа.</summary>
    private sealed class FixedBuffer(byte[] buffer) : IBufferWriter<byte>
    {
        public int Written { get; private set; }

        public void Advance(int count) => Written = checked(Written + count);

        public Memory<byte> GetMemory(int sizeHint = 0) => Rest(sizeHint);

        public Span<byte> GetSpan(int sizeHint = 0) => Rest(sizeHint).Span;

        private Memory<byte> Rest(int sizeHint)
        {
            var rest = buffer.AsMemory(Written);
            return rest.Length >= Math.Max(sizeHint, 1)
                ? rest
                : throw new InvalidOperationException(string.Create(CultureInfo.InvariantCulture, $"Настройки движка не помещаются в {buffer.Length} байт."));
        }
    }
}
