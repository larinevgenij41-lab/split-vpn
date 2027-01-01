using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SplitVpn.App.Services;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.State;
using Wpf.Ui.Controls;

namespace SplitVpn.App.ViewModels;

public sealed record TrafficRow(string Application, string Remote, string Local, string Tunnel, string Address, bool CanCheck);

public sealed record TrafficSummary(string Name, string Transfer, string Quality);

public sealed partial class TrafficViewModel(MainViewModel main) : PageViewModel(main, "Трафик", SymbolRegular.DataUsage24)
{
    private readonly Stopwatch _sinceRead = Stopwatch.StartNew();
    private List<TrafficRow> _snapshot = [];
    private bool _reading;
    private int _generation;

    [ObservableProperty] private string _filter = "";
    [ObservableProperty] private bool _paused;
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _snapshotTime = "";
    [ObservableProperty] private IReadOnlyList<TrafficRow> _rows = [];
    [ObservableProperty] private IReadOnlyList<TrafficSummary> _tunnels = [];

    public override Task OnOpenedAsync()
    {
        UpdateTunnels(Main.Status);
        return Paused ? Task.CompletedTask : ReadAsync();
    }

    public override void OnStatus(StatusDto? status)
    {
        if (Main.CurrentPage != this || !Main.IsWindowVisible) { return; }
        UpdateTunnels(status);
        if (!Paused && _sinceRead.Elapsed >= TimeSpan.FromSeconds(2)) { _ = ReadAsync(); }
    }

    internal void ClearSnapshot()
    {
        _generation++;
        _snapshot = [];
        Rows = [];
        SnapshotTime = "";
        Summary = "";
        Tunnels = [];
    }

    private void UpdateTunnels(StatusDto? status)
    {
        Tunnels = status?.Tunnels.Where(t => t.State == ConnectionState.Connected).Select(t =>
        {
            var speed = Main.Home.Tunnels.FirstOrDefault(row => row.ProfileId == t.ProfileId)?.Rate;
            var transfer = $"За сеанс ↑ {Format.Bytes(t.BytesSent)}   ↓ {Format.Bytes(t.BytesReceived)}";
            var quality = t.Quality is { } q
                ? $"Проверка в {Format.Time(q.CheckedUtc)} · {Format.Quality(q)}"
                : "Нет замеров для этого пути";
            return new TrafficSummary(t.Name, speed is null ? transfer : $"{transfer}     {speed}", quality);
        }).ToList() ?? [];
    }

    [RelayCommand]
    private async Task ReadAsync()
    {
        if (_reading || !Main.IsWindowVisible || Main.CurrentPage != this) { return; }
        _reading = true;
        var generation = _generation;
        var status = Main.Status;
        try
        {
            var rows = await Task.Run(() => BuildRows(TcpSnapshot.Read(), status?.Tunnels ?? []));
            if (generation != _generation || !Main.IsWindowVisible || Main.CurrentPage != this) { return; }
            _snapshot = rows;
            SnapshotTime = $"Снимок в {DateTime.Now:HH:mm:ss}";
            ApplyFilter();
        }
        catch (Exception ex) when (ex is Win32Exception or System.IO.InvalidDataException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            if (generation != _generation) { return; }
            _snapshot = [];
            ApplyFilter();
            SnapshotTime = "Не удалось прочитать таблицу TCP Windows. Повторите обновление.";
        }
        finally
        {
            _reading = false;
            _sinceRead.Restart();
        }
    }

    internal static List<TrafficRow> BuildRows(IEnumerable<(TcpSocket Socket, string ProcessName)> sockets,
        IReadOnlyList<TunnelStatusDto> tunnels)
    {
        var paths = tunnels.Where(t => t.VpnAddress is not null && t.State == ConnectionState.Connected)
            .ToLookup(t => t.VpnAddress);
        var rows = new List<TrafficRow>();
        foreach (var (socket, name) in sockets)
        {
            var matches = paths[socket.Local.ToString()].ToList();
            var path = IPAddress.IsLoopback(socket.Local) ? "На компьютере" : matches.Count switch
            {
                0 => "Не определён",
                1 => matches[0].Name,
                _ => "Несколько туннелей",
            };
            rows.Add(new TrafficRow($"{name} · {socket.Pid}", new IPEndPoint(socket.Remote, socket.RemotePort).ToString(),
                new IPEndPoint(socket.Local, socket.LocalPort).ToString(), path, socket.Remote.ToString(),
                socket.Remote.AddressFamily == AddressFamily.InterNetwork));
        }

        return rows.OrderBy(r => r.Application, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Remote, StringComparer.Ordinal)
            .ThenBy(r => r.Local, StringComparer.Ordinal).ToList();
    }

    partial void OnFilterChanged(string value) => ApplyFilter();

    private void ApplyFilter()
    {
        var text = Filter.Trim();
        var matches = _snapshot.Where(r => r.Application.Contains(text, StringComparison.OrdinalIgnoreCase)
            || r.Remote.Contains(text, StringComparison.OrdinalIgnoreCase) || r.Local.Contains(text, StringComparison.OrdinalIgnoreCase)
            || r.Tunnel.Contains(text, StringComparison.OrdinalIgnoreCase)).ToList();
        Summary = $"Показано {matches.Count} из {_snapshot.Count}";
        if (!Rows.SequenceEqual(matches)) { Rows = matches; }
    }

    [RelayCommand]
    private void Check(TrafficRow row)
    {
        if (!row.CanCheck) { return; }
        Main.CheckAddress.Results.Clear();
        Main.CheckAddress.Note = null;
        Main.CheckAddress.Query = row.Address;
        Main.NavigateTo(Main.CheckAddress);
    }
}
