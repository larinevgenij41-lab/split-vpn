using System.Globalization;
using SplitVpn.Core.State;
using SplitVpn.Windows.Ras;

namespace SplitVpn.Service.Coordination;

/// <summary>
/// Контроль работающего сеанса RAS (SSTP, IKEv2, L2TP). Соединение с сервером может зависнуть, не закрываясь:
/// провайдер перестаёт пропускать пакеты, а Windows узнаёт об этом только по исчерпанию повторов TCP - через
/// 60-75 секунд (код 829). Всё это время трафик через туннель стоит. Служба замечает тишину сама: если от сервера
/// не пришло ни байта, через туннель уходит проба к контрольной цели; несколько проб подряд без ответа - сеанс
/// разрывается и сразу поднимается заново.
/// </summary>
public sealed partial class Coordinator
{
    /// <summary>Как часто проверяется, пришли ли от сервера новые данные.</summary>
    internal static readonly TimeSpan LinkWatchInterval = TimeSpan.FromSeconds(5);

    /// <summary>Пауза перед повторной пробой после неудачной.</summary>
    internal static readonly TimeSpan LinkWatchRetry = TimeSpan.FromSeconds(1);

    /// <summary>Сколько ждать ответа пробы. Короче обычной проверки готовности: сеанс уже работал, задержка известна.</summary>
    internal static readonly TimeSpan LinkWatchProbeTimeout = TimeSpan.FromSeconds(3);

    /// <summary>Сколько проб подряд должно не пройти, чтобы сеанс был разорван. Одна потерянная проба его не рвёт.</summary>
    internal const int LinkWatchFailureLimit = 2;

    /// <summary>
    /// Тишину RAS проверяем сразу, качество работающего пути RAS и AnyConnect - раз в 30 секунд.
    /// Только тишина RAS может привести к разрыву сеанса.
    /// </summary>
    private bool StartLinkWatch()
    {
        if (_state.Intent != Intent.Connected || Facts.ProfileTestRunning || Facts.Primary is null)
        {
            return false;
        }

        var now = _deps.Time.GetUtcNow();
        foreach (var tunnel in Facts.Tunnels.Values.Where(t => t is { Ssh: null, Verified: true, IsUp: true, LinkWatchRunning: false, HangUpPending: false }).ToList())
        {
            if (now < tunnel.NextLinkWatchAt || tunnel.Adapter is not { IsUp: true, Addresses.Count: > 0 } adapter)
            {
                continue;
            }

            var received = tunnel.Statistics?.BytesReceived;
            // Первая проверка сеанса только запоминает счётчик: сравнивать его ещё не с чем.
            var silent = tunnel.Connection is not null && received == tunnel.LinkWatchReceived;
            tunnel.LinkWatchReceived = received;
            if (!silent)
            {
                // Данные от сервера идут: связь есть.
                tunnel.LinkWatchFailures = 0;
                tunnel.NextLinkWatchAt = now + LinkWatchInterval;
                if (tunnel.Quality.Last is { } last && last.CheckedUtc <= now && now - last.CheckedUtc < TimeSpan.FromSeconds(30))
                {
                    continue;
                }
            }

            var targets = ForeignTargetsOf(tunnel);
            if (targets.Count == 0)
            {
                tunnel.NextLinkWatchAt = now + LinkWatchInterval;
                continue;
            }

            tunnel.LinkWatchRunning = true;
            var profileId = tunnel.ProfileId;
            var handle = tunnel.Connection;
            var quality = tunnel.Quality;
            var name = tunnel.Name;
            var addresses = adapter.Addresses;
            var sessionToken = (tunnel.LinkWatchCancellation ??= new CancellationTokenSource()).Token;
            _ = Task.Run(async () =>
            {
                var verdict = ProbeVerdict.Failed;
                var started = _deps.Time.GetTimestamp();
                try
                {
                    using var limit = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
                    limit.CancelAfter(LinkWatchProbeTimeout);
                    verdict = await ProbeAsync(targets, addresses, limit.Token);
                }
                catch (OperationCanceledException) when (sessionToken.IsCancellationRequested) { return; }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _deps.Logger.LogWarning(ex, "Контроль связи «{Name}» прерван", name);
                }

                if (sessionToken.IsCancellationRequested)
                {
                    return;
                }

                var duration = _deps.Time.GetElapsedTime(started);
                await EnqueueAsync("LinkWatch", async () =>
                {
                    if (Facts.Tunnels.GetValueOrDefault(profileId) is not { } current || current.Quality != quality) { return; }
                    current.LinkWatchRunning = false;
                    if (_state.Intent != Intent.Connected || !current.Verified || current.HangUpPending
                        || current.Luid != adapter.Luid || !current.Adapter!.Addresses.SequenceEqual(addresses)
                        || !targets.SequenceEqual(ForeignTargetsOf(current))) { return; }

                    await RecordQualityAsync(current, duration, verdict == ProbeVerdict.Connected, verdict == ProbeVerdict.Refused);
                    if (silent && handle is { } ras && current.Quality == quality)
                    {
                        await OnLinkWatchAsync(profileId, ras, verdict != ProbeVerdict.Failed, CancellationToken.None, duration);
                    }
                });
            });
        }

        // Сверка не нужна: результат придёт в очередь отдельным событием.
        return false;
    }

    internal async Task RecordQualityAsync(TunnelFacts tunnel, TimeSpan duration, bool connected, bool refused = false)
    {
        var wasDegraded = tunnel.Quality.Degraded;
        tunnel.Quality.Record(_deps.Time.GetUtcNow(), duration, connected, refused);
        if (wasDegraded == tunnel.Quality.Degraded) { return; }

        Journal(connected ? "Сведения" : "Предупреждение", connected
            ? $"«{tunnel.Name}»: доступность контрольных целей восстановлена."
            : $"«{tunnel.Name}»: три проверки подряд без успешного соединения. Приоритет в резервных группах снижен.");
        await ReconcileAsync(CancellationToken.None);
    }

    internal async Task OnLinkWatchAsync(Guid profileId, RasConnectionHandle handle, bool alive, CancellationToken cancellationToken, TimeSpan? probeDuration = null)
    {
        if (Facts.Tunnels.GetValueOrDefault(profileId) is not { } tunnel || tunnel.Connection != handle)
        {
            return;
        }

        var now = _deps.Time.GetUtcNow();
        tunnel.LinkWatchRunning = false;
        if (tunnel.HangUpPending)
        {
            // Сеанс уже решено разорвать: разрыв повторяет сверка, проба ничего не добавляет.
            return;
        }

        if (alive || !tunnel.Verified || _state.Intent != Intent.Connected)
        {
            tunnel.LinkWatchFailures = 0;
            tunnel.NextLinkWatchAt = now + LinkWatchInterval;
            return;
        }

        if (++tunnel.LinkWatchFailures < LinkWatchFailureLimit)
        {
            tunnel.NextLinkWatchAt = now + LinkWatchRetry;
            _deps.Logger.LogInformation("«{Name}»: данных от сервера нет, проба через туннель не прошла ({Attempt} из {Total}): {State}",
                tunnel.Name, tunnel.LinkWatchFailures, LinkWatchFailureLimit, LinkWatchState(tunnel, now, probeDuration));
            return;
        }

        // Устойчивый сеанс переподключается сразу и с первой попытки; короткий идёт по растущей паузе,
        // иначе неработающее подключение дозванивалось бы по кругу каждые несколько секунд.
        var stable = tunnel.WasStableSession(now);
        _deps.Logger.LogWarning("«{Name}»: соединение признано зависшим ({Attempt} из {Total}): {State}",
            tunnel.Name, tunnel.LinkWatchFailures, LinkWatchFailureLimit, LinkWatchState(tunnel, now, probeDuration));
        Journal("Ошибка", $"«{tunnel.Name}»: соединение зависло - данных от сервера нет, пробы через туннель без ответа. Переподключение.");
        // Отметка обрыва и срок дозвона - до разрыва: исключение из него не должно их пропустить, иначе новый
        // сеанс не ждал бы ServerHoldWindow, а дозвон шёл бы без паузы. До сервера разрыв по зависшему соединению
        // мог не дойти: он ещё держит прежний сеанс.
        tunnel.UncleanDropUtc = now;
        TimeSpan? delay = null;
        if (stable)
        {
            tunnel.ResetRetries();
            tunnel.NextDialAt = now;
        }
        else
        {
            delay = ScheduleRetry(tunnel, now);
        }

        // Отказ RasHangUp не повторяет счёт: туннель ждёт повтора разрыва, контроль связи его больше не пробует.
        await HangUpOrDeferAsync(tunnel, "соединение зависло", cancellationToken);
        if (delay is { } wait)
        {
            Journal("Сведения", string.Create(CultureInfo.InvariantCulture, $"«{tunnel.Name}»: следующая попытка через {wait.TotalSeconds:F0} с."));
        }

        await ReconcileAsync(cancellationToken);
    }

    /// <summary>Состояние сеанса для разбора зависаний по журналу; на решение контроля не влияет. Счётчики - по последнему опросу RAS.</summary>
    private string LinkWatchState(TunnelFacts tunnel, DateTimeOffset now, TimeSpan? probeDuration)
    {
        static string Seconds(TimeSpan? value) => value is { } time ? time.TotalSeconds.ToString("F1", CultureInfo.InvariantCulture) + " с" : "неизвестно";
        static string Bytes(ulong? value) => value is { } bytes ? bytes.ToString(CultureInfo.InvariantCulture) + " Б" : "неизвестно";

        var statistics = tunnel.Statistics;
        var grew = tunnel.ReceivedGrew;
        TimeSpan? silence = grew is { } mark ? _deps.Time.GetElapsedTime(mark.Timestamp) : null;
        ulong? sentSince = statistics is not null && grew is { } start && statistics.BytesSent >= start.Sent ? statistics.BytesSent - start.Sent : null;
        return $"сеансу {Seconds(now - tunnel.SessionStartedUtc)}, принято {Bytes(statistics?.BytesReceived)}, отправлено {Bytes(statistics?.BytesSent)}, "
            + $"приём не растёт {Seconds(silence)}, отправлено за это время {Bytes(sentSince)}, проба шла {Seconds(probeDuration)}";
    }
}
