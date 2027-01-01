using System.Buffers.Binary;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;

namespace SplitVpn.Service.Diagnostics;

/// <summary>События согласования IPsec. Сопоставление по адресу и времени, без записи адресов или содержимого событий.</summary>
internal static class IkeDialDiagnostics
{
    internal static string Read(DateTimeOffset start, DateTimeOffset end, IReadOnlyList<uint> servers)
    {
        var filter = string.Create(CultureInfo.InvariantCulture,
            $"*[System[(EventID=1043 or EventID=1028 or EventID=1013) and TimeCreated[@SystemTime>='{start.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}' and @SystemTime<='{end.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}']]]");
        using var reader = new EventLogReader(new EventLogQuery("Microsoft-Windows-IKE/Operational", PathType.LogName, filter));
        var main = 0;
        var quick = 0;
        var ended = 0;
        var scanned = 0;
        for (; scanned < 64; scanned++)
        {
            using var record = reader.ReadEvent();
            if (record is null) { break; }
            var fields = record.Properties;
            // MainModePeerAddress у 1043/1013, RemoteAddress у 1028.
            var index = record.Id == 1028 ? 6 : 3;
            if (fields.Count <= index || fields[index].Value is not byte[] peer || !Matches(peer, servers)) { continue; }
            switch (record.Id)
            {
                case 1043: main++; break;
                case 1028: quick++; break;
                case 1013: ended++; break;
            }
        }

        return $"Main Mode установлен (1043): {main}, Quick Mode установлен (1028): {quick}, Main Mode завершён (1013): {ended}"
            + (scanned == 64 ? " (предел просмотра 64 события)" : "");
    }

    // SOCKADDR_IN: семейство в порядке байтов Windows, адрес в сетевом порядке. Порт может меняться при NAT.
    internal static bool Matches(ReadOnlySpan<byte> peer, IReadOnlyList<uint> servers) =>
        peer.Length >= 16 && BinaryPrimitives.ReadUInt16LittleEndian(peer) == 2 &&
        servers.Contains(BinaryPrimitives.ReadUInt32BigEndian(peer[4..]));
}
