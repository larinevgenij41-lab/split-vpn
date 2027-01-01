using SplitVpn.Core.Diagnostics;
using SplitVpn.Core.Net;
using SplitVpn.Windows.Native;
using Microsoft.Win32;
using Windows.Win32;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace SplitVpn.Windows.Net;

public readonly record struct RouteKey(Ipv4Cidr Destination, uint NextHop, ulong InterfaceLuid);

public sealed record RouteApplyResult(int Added, int Removed, int Failed, TimeSpan Elapsed, IReadOnlyList<string> Errors);

public sealed record BestRoute(ulong InterfaceLuid, uint NextHop, Ipv4Cidr Destination, uint SourceAddress);

/// <summary>
/// Удаляет только маршруты с меткой и записью об их создании программой.
/// </summary>
public static unsafe class RouteOps
{
    public const uint MarkerMetric = 3917;
    private const string JournalPath = @"SOFTWARE\SplitVpn\OwnedRoutes";

    private const uint ErrorObjectAlreadyExists = 5010;
    private const uint ErrorNotFound = 1168;
    private const int MaxReportedErrors = 20;

    public static IReadOnlyList<RouteKey> ListMarked()
    {
        using var root = OpenRegistry();
        using var journal = root.OpenSubKey(JournalPath);
        var owned = OwnedKeys(journal);
        return NetInventory.ReadRoutesV4()
            .Where(r => IsOwned(r, owned))
            .Select(KeyOf)
            .ToList();
    }

    /// <summary>Приводит помеченные маршруты к желаемому набору: сначала добавляет, затем удаляет лишние.</summary>
    public static RouteApplyResult Reconcile(IReadOnlyCollection<RouteKey> desired, Action<int, int>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(desired);
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var snapshot = NetInventory.ReadRoutesV4();
        using var root = OpenRegistry();
        using var journal = desired.Count > 0
            ? CreateJournal(root)
            : root.OpenSubKey(JournalPath, writable: true);
        var owned = OwnedKeys(journal);
        if (journal is not null)
        {
            var current = snapshot.Where(r => r.RouteMetric == MarkerMetric && r.Protocol == (uint)NL_ROUTE_PROTOCOL.MIB_IPPROTO_NETMGMT)
                .Select(r => JournalKey(KeyOf(r))).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var missing in owned.Where(key => !current.Contains(key)))
            {
                journal.DeleteValue(missing, throwOnMissingValue: false);
            }
        }

        return Reconcile(desired, snapshot, owned, route => CreateOwned(route, journal!),
            route => DeleteOwned(route, journal!), progress) with { Elapsed = stopwatch.Elapsed };
    }

    internal static RouteApplyResult Reconcile(IReadOnlyCollection<RouteKey> desired, IReadOnlyList<RouteEntry> snapshot,
        HashSet<string> owned, Func<RouteKey, uint> add, Func<RouteKey, uint> delete, Action<int, int>? progress = null)
    {
        var existing = snapshot.Where(r => IsOwned(r, owned)).Select(KeyOf).ToHashSet();
        var present = snapshot.Select(KeyOf).ToHashSet();
        var wanted = desired.ToHashSet();
        var errors = new List<string>();
        var added = 0;
        var removed = 0;
        var failed = 0;
        var additions = wanted.Where(r => !present.Contains(r)).ToList();
        var deletions = existing.Where(r => !wanted.Contains(r)).ToList();
        var total = additions.Count + deletions.Count;
        var completed = 0;
        progress?.Invoke(0, total);

        // Интерфейс исчез (туннель разорван раньше, чем об этом узнала служба): остальные маршруты на него
        // не добавятся тоже. Без этой отсечки тысячи вызовов по очереди получали «Элемент не найден».
        var gone = new HashSet<ulong>();
        var failedRoutes = new HashSet<RouteKey>();
        var skipped = 0;
        foreach (var route in additions)
        {
            if (gone.Contains(route.InterfaceLuid))
            {
                failed++;
                failedRoutes.Add(route);
                skipped++;
                progress?.Invoke(++completed, total);
                continue;
            }

            // Такой же маршрут с другой метрикой уже есть (например, /32 к серверу, который добавляет RAS):
            // трафик идёт как нужно, но это не наш маршрут — не считать добавленным при каждой сверке.
            var code = add(route);
            if (code != ErrorObjectAlreadyExists)
            {
                Count(code, "добавление", route, ref added, ref failed, errors);
            }

            if (code != 0 && code != ErrorObjectAlreadyExists)
            {
                failedRoutes.Add(route);
            }
            if (code == ErrorNotFound)
            {
                gone.Add(route.InterfaceLuid);
            }

            progress?.Invoke(++completed, total);
        }

        if (skipped > 0)
        {
            errors.Add($"ещё {skipped} маршрутов на исчезнувший интерфейс не добавлялись");
        }

        foreach (var route in deletions)
        {
            if (failedRoutes.Count > 0 && StillPermitted(route, failedRoutes))
            {
                progress?.Invoke(++completed, total);
                continue;
            }

            Count(delete(route), "удаление", route, ref removed, ref failed, errors);
            progress?.Invoke(++completed, total);
        }

        return new RouteApplyResult(added, removed, failed, TimeSpan.Zero, errors);
    }

    internal static bool StillPermitted(RouteKey route, HashSet<RouteKey> desired)
    {
        for (var bits = route.Destination.PrefixLength; bits >= 0; bits--)
        {
            var parent = new Ipv4Cidr(route.Destination.Network & Ipv4Cidr.MaskOf(bits), bits);
            if (desired.Contains(route with { Destination = parent })) { return true; }
        }

        return false;
    }

    public static RouteApplyResult RemoveAllMarked() => Reconcile([]);

    public static uint Add(RouteKey route)
    {
        using var root = OpenRegistry();
        using var journal = CreateJournal(root);
        var code = CreateOwned(route, journal);
        return code == ErrorObjectAlreadyExists ? 0 : code;
    }

    public static uint Delete(RouteKey route)
    {
        using var root = OpenRegistry();
        using var journal = root.OpenSubKey(JournalPath, writable: true);
        return journal is not null && NetInventory.ReadRoutesV4().Any(row => KeyOf(row) == route && IsOwned(row, OwnedKeys(journal)))
            ? DeleteOwned(route, journal) : 0;
    }

    private static uint CreateOwned(RouteKey route, RegistryKey journal)
    {
        if (TunnelInterfaceConfig.InterfaceGuid(route.InterfaceLuid) is not { } interfaceGuid)
        {
            return ErrorNotFound;
        }

        var code = (uint)PInvoke.CreateIpForwardEntry2(ToRow(route));
        if (code == 0)
        {
            try
            {
                journal.SetValue(JournalKey(route), interfaceGuid.ToString("D"), RegistryValueKind.String);
            }
            catch
            {
                _ = PInvoke.DeleteIpForwardEntry2(ToRow(route));
                throw;
            }
        }

        return code;
    }

    private static uint DeleteOwned(RouteKey route, RegistryKey journal)
    {
        var row = ToRow(route);
        var code = (uint)PInvoke.DeleteIpForwardEntry2(row);
        if (code is 0 or ErrorNotFound)
        {
            journal.DeleteValue(JournalKey(route), throwOnMissingValue: false);
        }

        return code == ErrorNotFound ? 0 : code;
    }

    private static RegistryKey OpenRegistry() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    private static RegistryKey CreateJournal(RegistryKey root) => root.CreateSubKey(JournalPath, writable: true, RegistryOptions.Volatile);

    private static HashSet<string> OwnedKeys(RegistryKey? journal) =>
        new(journal?.GetValueNames() ?? [], StringComparer.OrdinalIgnoreCase);

    private static RouteKey KeyOf(RouteEntry row) => new(row.Destination, row.NextHop, row.InterfaceLuid);

    internal static string JournalKey(RouteKey route) =>
        FormattableString.Invariant($"{route.Destination}|{Ipv4.Format(route.NextHop)}|{route.InterfaceLuid}");

    private static bool IsOwned(RouteEntry route, HashSet<string> owned) => route.RouteMetric == MarkerMetric
        && route.Protocol == (uint)NL_ROUTE_PROTOCOL.MIB_IPPROTO_NETMGMT && owned.Contains(JournalKey(KeyOf(route)));

    public static BestRoute? FindBestRoute(uint destination)
    {
        var target = SockAddr(destination);
        var code = PInvoke.GetBestRoute2(null, 0, null, target, 0, out var row, out var source);
        if (code != 0)
        {
            return null;
        }

        return new BestRoute(
            row.InterfaceLuid.Value,
            NetInventory.ToHostOrder(row.NextHop.Ipv4.sin_addr.S_un.S_addr),
            new Ipv4Cidr(NetInventory.ToHostOrder(row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr), row.DestinationPrefix.PrefixLength),
            NetInventory.ToHostOrder(source.Ipv4.sin_addr.S_un.S_addr));
    }

    private static MIB_IPFORWARD_ROW2 ToRow(RouteKey route)
    {
        MIB_IPFORWARD_ROW2 row;
        PInvoke.InitializeIpForwardEntry(&row);
        row.InterfaceLuid.Value = route.InterfaceLuid;
        row.DestinationPrefix.Prefix = SockAddr(route.Destination.Network);
        row.DestinationPrefix.PrefixLength = (byte)route.Destination.PrefixLength;
        row.NextHop = SockAddr(route.NextHop);
        row.Metric = MarkerMetric;
        row.Protocol = NL_ROUTE_PROTOCOL.MIB_IPPROTO_NETMGMT;
        return row;
    }

    private static SOCKADDR_INET SockAddr(uint address)
    {
        var value = default(SOCKADDR_INET);
        value.si_family = ADDRESS_FAMILY.AF_INET;
        value.Ipv4.sin_family = ADDRESS_FAMILY.AF_INET;
        value.Ipv4.sin_addr.S_un.S_addr = NetInventory.ToNetworkOrder(address);
        return value;
    }

    /// <summary>Подробный журнал: не больше этого числа отдельных маршрутов за одну сверку (база — тысячи).</summary>
    private const int MaxTracedRoutes = 50;

    private static void Count(uint code, string operation, RouteKey route, ref int succeeded, ref int failed, List<string> errors)
    {
        if (Verbose.IsOn && succeeded + failed < MaxTracedRoutes)
        {
            Verbose.Write("Routes", $"{operation} {route.Destination} через {Ipv4.Format(route.NextHop)} (LUID {route.InterfaceLuid}): {(code == 0 ? "ok" : NativeCallException.Describe(code))}");
        }

        if (code == 0)
        {
            succeeded++;
            return;
        }

        failed++;
        if (errors.Count < MaxReportedErrors)
        {
            errors.Add($"{operation} {route.Destination} через {Ipv4.Format(route.NextHop)} (LUID {route.InterfaceLuid}): {NativeCallException.Describe(code)}");
        }
    }
}
