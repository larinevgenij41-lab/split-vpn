using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;

namespace SplitVpn.App.ViewModels;

public sealed record DomainPreset(string Name, string[] Domains);

public sealed partial class RoutingViewModel
{
    public static IReadOnlyList<DomainPreset> Presets { get; } =
    [
        new("YouTube", ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtube-nocookie.com"]),
        new("Telegram", ["telegram.org", "t.me", "telegram.me", "telegra.ph"]),
        new("Discord", ["discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"]),
        new("GitHub", ["github.com", "githubassets.com", "githubusercontent.com"]),
        new("Steam", ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com"]),
    ];

    public ObservableCollection<NetworkRoute> NetworkProfiles { get; } = [];
    [ObservableProperty] private DomainPreset? _preset = Presets[0];
    [ObservableProperty] private BoardColumn? _destination;
    [ObservableProperty] private NetworkRoute? _selectedNetwork;

    [ObservableProperty] private string? _networkDescription;

    partial void OnSelectedNetworkChanged(NetworkRoute? value) =>
        NetworkDescription = value is null ? null : "Остальной интернет → " +
            (Columns.FirstOrDefault(c => c.Target == value.Target)?.Title ?? "Блокировать (цель недоступна)");

    [RelayCommand]
    private void AddPreset()
    {
        if (!_loaded || Preset is null || Destination is not { } target || !Columns.Contains(target))
        {
            ShowError("Выберите колонку для набора."); return;
        }
        var missing = Preset.Domains.Where(d => !_cards.Exists(c => c.Kind == CardKind.Domain
            && string.Equals(c.Title, d, StringComparison.OrdinalIgnoreCase))).ToList();
        if (missing.Count == 0) { ShowInfo("Все домены уже на доске."); return; }
        var folder = CreateFolder(target);
        folder.Name = UniqueFolderName(Preset.Name);
        foreach (var domain in missing) { Add(folder, domain); }
        ShowInfo($"Добавлено доменов — {folder.Cards.Count}. Существующие правила сохранены.");
    }

    [RelayCommand]
    private void BindNetwork()
    {
        if (!_loaded || Main.Status is not { PrimaryAdapterId: { } id, PrimaryGateway: > 0 } status)
        {
            ShowError("Нет основного адаптера со шлюзом IPv4."); return;
        }
        if (Destination is not { } column || !Columns.Contains(column) || column.IsAnyConnect || column.Target == RouteTarget.Direct)
        {
            ShowError("Выберите VPN, группу или блокировку. Прямой выход и AnyConnect недоступны для автоматического выбора."); return;
        }
        var gateway = status.PrimaryGateway.Value;
        var old = NetworkProfiles.FirstOrDefault(n => n.Adapter == id && n.Gateway == gateway);
        if (old is not null) { NetworkProfiles.Remove(old); }
        var route = new NetworkRoute(id, gateway, column.Target, $"{status.PrimaryAdapterName} · {Ipv4.Format(gateway)}");
        NetworkProfiles.Add(route);
        SelectedNetwork = route;
        Dirty = true;
        Preview();
    }

    [RelayCommand]
    private void ForgetNetwork()
    {
        if (SelectedNetwork is { } route && NetworkProfiles.Remove(route)) { Dirty = true; Preview(); }
    }
}
