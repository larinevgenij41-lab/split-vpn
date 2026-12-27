using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;
using SplitVpn.Windows.Dns;

namespace SplitVpn.Service.Coordination;

public sealed partial class Coordinator
{
    /// <summary>Чтение текущей защиты и таблицы маршрутов в очереди службы. Пакеты не отправляются.</summary>
    internal LeakAudit AuditLeaks()
    {
        var lines = new List<string>();
        var counts = _deps.Wfp.InstalledCounts(includeDirect: true);
        var active = ProtectionActive && !_state.ProtectionSuspended;
        var intact = active && Facts.AppliedFilters.TryGetValue(FilterGroup.Base, out var baseline) && baseline.Count > 0
            && Enum.GetValues<FilterGroup>().All(g => Facts.AppliedFilters.TryGetValue(g, out var group)
                && counts.TryGetValue(g, out var count) && group.Count == count);
        lines.Add(!active ? "Внимание! Защита выключена или приостановлена."
            : intact ? "Число установленных фильтров WFP совпадает с планом службы."
            : "Внимание! Не удалось подтвердить полный комплект фильтров WFP.");
        var specs = Facts.AppliedFilters.GetValueOrDefault(FilterGroup.Base).Specs ?? [];
        lines.Add(intact && specs.Any(s => s is { Family: FilterFamily.Both, Action: FilterAction.Block, Conditions.Count: 0 })
            ? "Базовый запрет охватывает IPv4 и IPv6." : "Базовый запрет IPv4 и IPv6 не подтверждён.");
        lines.Add(intact && specs.Any(s => s.Family == FilterFamily.Forwarded && s.Action == FilterAction.Block)
            ? "Пересылка IP через Windows заблокирована."
            : "Блокировка IP-пересылки не подтверждена. Проверьте выход в интернет из гостевых систем.");
        if (_settings.OutageMode == OutageMode.AllowAll)
            lines.Add("При обрыве разрешён прямой выход в интернет.");
        if (_settings.DnsDirectOnOutage)
            lines.Add("При обрыве разрешены запросы DNS через провайдера.");
        if (Facts.Primary is { } primary)
        {
            var dns = _deps.Dns.ReadNameServer(primary.InterfaceGuid);
            var local = InterfaceDnsOps.IsLoopback(dns) || primary.Addresses.Any(ip =>
                InterfaceDnsOps.SameServers(dns, InterfaceDnsOps.ProxyNameServers(Ipv4.Format(ip))));
            lines.Add(!_deps.DnsProxy.IsRunning || !local ? "Проверьте DNS основного адаптера и работу DNS-посредника."
                : Facts.DnsMode == DnsProxyMode.DirectAllowed ? "DNS-посреднику разрешены прямые запросы."
                : Facts.DnsMode == DnsProxyMode.Offline ? "DNS-посредник запущен, но основной маршрут DNS недоступен."
                : "На основном адаптере указан локальный DNS. DNS-посредник запущен.");
        }
        else lines.Add("Основной адаптер не определён. DNS проверить не удалось.");

        if (active && Facts.Policy is { } policy)
        {
            foreach (var ip in new[] { "1.1.1.1", "8.8.8.8", "77.88.8.8" })
            {
                var address = Ipv4.Parse(ip);
                var path = policy.Classify(address);
                if (path.Decision is not (Decision.Vpn or Decision.Direct))
                {
                    lines.Add($"{ip} — {TargetNameFor(path)}. Сравнение пути неприменимо.");
                    continue;
                }
                var expected = path.Decision == Decision.Direct ? Facts.Primary?.Luid : Facts.Tunnels.GetValueOrDefault(path.Tunnel)?.Luid;
                var actual = _deps.Probes.FindBestRoute(address)?.InterfaceLuid;
                var result = expected is null ? "целевой интерфейс недоступен" : actual is null ? "маршрут не найден"
                    : actual == expected ? "интерфейс совпадает" : "маршрут отличается от правила, проверьте адрес";
                lines.Add($"{ip} — {TargetNameFor(path)}, {result}.");
            }
        }
        foreach (var a in Adapters().Where(a => !a.IsHardware || a.IsTrusted))
        {
            var note = a.IsTrusted ? "доверенный, проверьте разрешённые локальные сети" : "виртуальный или программный адаптер";
            lines.Add($"{a.Name} — {note}.");
        }
        lines.Add("Проверка не измеряет внешний IP, DNS браузера или трафик внутри виртуальных машин. Мосты и часть режимов NAT обходят IP-пересылку Windows.");
        return new LeakAudit(lines);
    }
}
