using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;

namespace SplitVpn.App.ViewModels;

public sealed partial class RoutingViewModel
{
    [ObservableProperty] private string? _previewText;
    [ObservableProperty] private IReadOnlyList<SettingsVersion> _history = [];
    [ObservableProperty] private SettingsVersion? _selectedVersion;

    [RelayCommand]
    private Task HistoryAsync() => RunAsync(async () =>
    {
        History = await Service.RequestAsync<List<SettingsVersion>>(new SettingsHistoryRequest());
        SelectedVersion = History.Count > 0 ? History[0] : null;
        if (History.Count == 0) { ShowInfo("Предыдущих версий пока нет."); }
    });

    [RelayCommand]
    private Task RestoreBoardAsync() => RunAsync(async () =>
    {
        if (SelectedVersion is not { } selected || !_loaded) { return; }
        if (Dirty) { ShowError("Сохраните или отмените текущие правки."); return; }
        var edits = EditGeneration;
        var previous = await Service.RequestAsync<AppSettings>(new HistoricalSettingsRequest(selected.Id));
        if (edits != EditGeneration || _loading != 0 || _saving != 0) { return; }
        var candidate = RoutesOnto(previous, _settings);
        var validation = SettingsValidator.Validate(candidate, _settings);
        if (!validation.IsValid) { ShowError(string.Join(Environment.NewLine, validation.Errors.Take(4))); return; }
        PopulateBoard(candidate);
        Dirty = true;
        Preview();
        ShowInfo("Версия загружена на доску. Проверьте изменения и нажмите «Сохранить и применить».");
    });

    internal static AppSettings RoutesOnto(AppSettings from, AppSettings current) => current with
    {
        NetworkRoutes = from.NetworkRoutes,
        Rules = from.Rules, DomainRules = from.DomainRules, RoutingFolders = from.RoutingFolders,
        DefaultTarget = from.DefaultTarget, GeoTarget = from.GeoTarget, BypassTarget = from.BypassTarget, Groups = from.Groups,
        Profiles = current.Profiles.Select(p => p.Protocol == VpnProtocol.AnyConnect && from.Profile(p.Id) is { Protocol: VpnProtocol.AnyConnect } old
            ? p with { AnyConnect = p.AnyConnect with { ServerNetworksTarget = old.AnyConnect.ServerNetworksTarget,
                UserRulesOverrideServerNetworks = old.AnyConnect.UserRulesOverrideServerNetworks } } : p).ToList(),
    };

    [RelayCommand]
    private void Preview()
    {
        if (!_loaded) { ShowError("Дождитесь загрузки доски."); return; }
        PreviewText = DescribeRoutes(_settings, BoardSettings(_settings));
    }

    internal static string DescribeRoutes(AppSettings before, AppSettings after)
    {
        static string Label(AppSettings s, RouteTarget t) => t.IsTunnel(out var id) ? s.Profile(id)?.Name ?? t.ToString()
            : t.IsGroup(out var group) ? s.Group(group)?.Name ?? t.ToString() : t.ToString();
        static Dictionary<string, string> Map(AppSettings s)
        {
            var items = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (where, target) in WithBypassTarget(s).AllTargets) { items[where] = Label(s, target); }
            foreach (var profile in s.NetworkRoutes) { items["Сеть " + profile.Name] = Label(s, profile.Target); }
            string Priority(RoutePriority priority, Guid? folder) => SettingsSerializer.EffectivePriority(priority, folder, s.RoutingFolders) switch
            {
                RoutePriority.High => "высокий", RoutePriority.Low => "низкий", _ => "обычный",
            };
            foreach (var r in s.Rules) { items["подсеть " + r.Cidr] += " · " + Priority(r.Priority, r.FolderId); }
            foreach (var r in s.DomainRules) { items["домен " + r.Suffix] += " · " + Priority(r.Priority, r.FolderId); }
            foreach (var g in s.Groups)
            {
                items["Группа " + g.Name] = (g.Mode == BalanceMode.Failover ? "резерв " : "балансировка ")
                    + string.Join(", ", g.Members.Select(id => s.Profile(id)?.Name ?? "удалено"));
            }
            return items;
        }

        var old = Map(before);
        var next = Map(after);
        var differences = old.Keys.Union(next.Keys, StringComparer.OrdinalIgnoreCase)
            .Where(k => old.GetValueOrDefault(k) != next.GetValueOrDefault(k))
            .Select(k => $"{k} · {old.GetValueOrDefault(k, "—")} → {next.GetValueOrDefault(k, "—")}").ToList();
        var validation = SettingsValidator.Validate(after, before);
        var issues = validation.Errors.Concat(validation.Warnings).Concat(Overlaps(after)).Take(10).ToList();
        return string.Join(Environment.NewLine, issues.Append($"Изменено назначений и групп — {differences.Count}.")
            .Concat(differences.Take(30)).Concat(differences.Count > 30 ? ["Показаны первые 30 изменений."] : []));
    }

    private static IEnumerable<string> Overlaps(AppSettings s)
    {
        var nets = new Dictionary<Ipv4Cidr, UserRuleSetting>();
        foreach (var rule in s.Rules)
        {
            if (Ipv4Cidr.TryParse(rule.Cidr, out var net) && !nets.TryAdd(net, rule)) { yield return $"Повтор сети {net}"; }
        }
        var names = new Dictionary<string, DomainRuleSetting>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in s.DomainRules)
        {
            var name = SettingsSerializer.NormalizeSuffix(rule.Suffix);
            if (!names.TryAdd(name, rule)) { yield return $"Повтор домена {name}"; }
        }
        RoutePriority Level(RoutePriority p, Guid? folder) => SettingsSerializer.EffectivePriority(p, folder, s.RoutingFolders);
        foreach (var (net, rule) in nets)
        {
            for (var n = net.PrefixLength - 1; n >= 0; n--)
            {
                if (!nets.TryGetValue(new(net.Network & Ipv4Cidr.MaskOf(n), n), out var parent)) { continue; }
                if (Level(parent.Priority, parent.FolderId) > Level(rule.Priority, rule.FolderId))
                    yield return $"Сеть {parent.Cidr} перекрывает {net} по приоритету.";
                else if (parent.Target != rule.Target) { yield return $"Пересечение сетей {parent.Cidr} и {net} с разными целями."; }
            }
        }
        foreach (var (domain, rule) in names)
        {
            for (var dot = domain.IndexOf('.'); dot >= 0; dot = domain.IndexOf('.', dot + 1))
            {
                if (!names.TryGetValue(domain[(dot + 1)..], out var parent)) { continue; }
                if (Level(parent.Priority, parent.FolderId) > Level(rule.Priority, rule.FolderId))
                    yield return $"Домен {parent.Suffix} перекрывает {domain} по приоритету.";
                else if (parent.Target != rule.Target) { yield return $"Разные цели у {parent.Suffix} и {domain}."; }
            }
        }
    }
}
