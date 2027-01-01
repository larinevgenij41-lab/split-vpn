using Microsoft.Extensions.Logging;
using SplitVpn.Core.Settings;
using SplitVpn.Windows.Ras;

namespace SplitVpn.Service.Coordination;

public sealed partial class Coordinator
{
    private Task _ikeRead = Task.CompletedTask;

    // Только принятые результаты текущего поколения. Для каждого непрерывного ряда тайм-аутов
    // одна запись с обеими попытками в основном журнале службы (попадает в архив диагностики).
    internal void RecordDialTimeout(TunnelFacts tunnel, RasDialResult result)
    {
        var previous = tunnel.PreviousTimeoutTrace;
        tunnel.PreviousTimeoutTrace = result.TimeoutTrace;
        if (result.TimeoutTrace is null)
        {
            tunnel.ConsecutiveDialTimeouts = 0;
            return;
        }

        if (++tunnel.ConsecutiveDialTimeouts != 2) { return; }

        var id = tunnel.ProfileId.ToString("N")[..8];
        var end = _deps.Time.GetUtcNow();
        var servers = tunnel.SessionServerAddresses.ToArray();
        _deps.Logger.LogWarning(
            "Повторный тайм-аут RAS: профиль {Id}, протокол {Protocol}, интерфейс {Index}, адресов сервера {Count}, защита {Protection}, последний обрыв {Drop}. Первая попытка: {First}. Вторая: {Second}",
            id, tunnel.Protocol, Facts.Primary?.InterfaceIndex, servers.Length, ProtectionActive, tunnel.UncleanDropUtc, previous, result.TimeoutTrace);

        if (tunnel.Protocol != VpnProtocol.L2tpIpsec || tunnel.DialStartedUtc is not { } start ||
            _deps.ReadIkeEvents is not { } read || servers.Length == 0) { return; }

        // Чтение журнала Windows может зависнуть. Актор его не ждёт, новые задачи в этом случае не копятся.
        if (!_ikeRead.IsCompleted)
        {
            _deps.Logger.LogWarning("Профиль {Id}: чтение IKE пропущено, предыдущее ещё не завершено", id);
            return;
        }

        _ikeRead = Task.Run(() =>
        {
            try
            {
                var summary = read(start, end, servers);
                _deps.Logger.LogInformation("Профиль {Id}: IKE по адресам сервера за последнюю попытку {Start:o} — {End:o}: {Summary}", id, start, end, summary);
            }
            catch (Exception ex)
            {
                _deps.Logger.LogWarning("Профиль {Id}: журнал IKE недоступен ({Type})", id, ex.GetType().Name);
            }
        });
    }
}
