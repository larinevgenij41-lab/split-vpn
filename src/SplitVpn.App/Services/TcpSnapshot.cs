using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace SplitVpn.App.Services;

internal sealed record TcpSocket(int Pid, IPAddress Local, ushort LocalPort, IPAddress Remote, ushort RemotePort);

/// <summary>Снимок Windows без содержимого пакетов и обратных DNS-запросов.</summary>
internal static partial class TcpSnapshot
{
    [LibraryImport("iphlpapi.dll")]
    private static unsafe partial uint GetExtendedTcpTable(byte* table, ref uint size, int order, uint family, int tableClass, uint reserved);

    public static List<(TcpSocket Socket, string ProcessName)> Read()
    {
        var sockets = ReadFamily(false);
        sockets.AddRange(ReadFamily(true));
        var names = new Dictionary<int, string>();
        return sockets.Select(socket =>
        {
            if (!names.TryGetValue(socket.Pid, out var name))
            {
                name = ProcessName(socket.Pid);
                names.Add(socket.Pid, name);
            }

            return (socket, name);
        }).ToList();
    }

    private static string ProcessName(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return "Неизвестный процесс";
        }
    }

    private static unsafe List<TcpSocket> ReadFamily(bool ipv6)
    {
        const uint insufficientBuffer = 122;
        const int ownerPidAll = 5;
        var family = ipv6 ? 23u : 2u;
        uint size = 0;
        var code = GetExtendedTcpTable(null, ref size, 0, family, ownerPidAll, 0);
        for (var attempt = 0; code == insufficientBuffer && attempt < 4; attempt++)
        {
            var buffer = new byte[size];
            fixed (byte* data = buffer)
            {
                code = GetExtendedTcpTable(data, ref size, 0, family, ownerPidAll, 0);
            }

            if (code == 0) { return Parse(buffer, ipv6); }
        }

        throw new Win32Exception((int)code);
    }

    // MIB_TCPROW_OWNER_PID и MIB_TCP6ROW_OWNER_PID. Порты в сетевом порядке байтов.
    internal static List<TcpSocket> Parse(ReadOnlySpan<byte> table, bool ipv6)
    {
        var width = ipv6 ? 56 : 24;
        if (table.Length < 4) { throw new System.IO.InvalidDataException(); }
        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        table = table[4..];
        if (count > table.Length / width) { throw new System.IO.InvalidDataException(); }
        var sockets = new List<TcpSocket>();
        for (var i = 0; i < count; i++, table = table[width..])
        {
            if (BinaryPrimitives.ReadUInt32LittleEndian(table[(ipv6 ? 48 : 0)..]) != 5) { continue; }
            var local = ipv6 ? new IPAddress(table[..16], BinaryPrimitives.ReadUInt32LittleEndian(table[16..]))
                : new IPAddress(table[4..8]);
            var remote = ipv6 ? new IPAddress(table[24..40], BinaryPrimitives.ReadUInt32LittleEndian(table[40..]))
                : new IPAddress(table[12..16]);
            sockets.Add(new TcpSocket(BinaryPrimitives.ReadInt32LittleEndian(table[(width - 4)..]), local,
                BinaryPrimitives.ReadUInt16BigEndian(table[(ipv6 ? 20 : 8)..]), remote,
                BinaryPrimitives.ReadUInt16BigEndian(table[(ipv6 ? 44 : 16)..])));
        }

        return sockets;
    }
}
