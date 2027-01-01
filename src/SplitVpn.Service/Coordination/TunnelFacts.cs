using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.OpenConnect;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Windows.Operations;
using SplitVpn.Windows.Ras;

namespace SplitVpn.Service.Coordination;

/// <summary>Что служба знает про один туннель. У каждого профиля своя запись телефонной книги RAS.</summary>
internal sealed class TunnelFacts(Guid profileId, string entryName)
{
    public Guid ProfileId { get; } = profileId;

    public string EntryName { get; } = entryName;

    public string Name { get; set; } = "";

    public ProfileRole Role { get; set; }

    /// <summary>Адрес сервера, который сейчас записан в телефонной книге.</summary>
    public string? AppliedEntryServer { get; set; }

    public ushort ServerPort { get; set; } = ServerAddress.DefaultPort;

    public VpnProtocol Protocol { get; set; } = VpnProtocol.Sstp;

    public IReadOnlyList<uint> ServerAddresses { get; set; } = [];

    /// <summary>
    /// Адреса, открытые этому сеансу: набор начала дозвона, суженный до одного адреса, когда он известен. Пока сеанс
    /// есть, открыты только они (Coordinator.OpenServerAddresses), независимо от обновления DNS.
    /// </summary>
    public IReadOnlyList<uint> SessionServerAddresses { get; set; } = [];

    /// <summary>Какие адреса сервера последний раз отброшены и почему: в журнал попадает только новое.</summary>
    public string? DroppedServerAddresses { get; set; }

    /// <summary>Адрес сервера, с которым RAS установил нынешнее соединение; null - RAS его не сообщил.</summary>
    public uint? SessionEndpoint { get; set; }

    public DateTimeOffset ServerResolvedUtc { get; set; }

    public DateTimeOffset NextServerResolveAt { get; set; }

    public bool ServerResolving { get; set; }

    public DateTimeOffset? ServerResolveStartedUtc { get; set; }

    public RasConnectionHandle? Connection { get; set; }

    public AdapterCandidate? Adapter { get; set; }

    /// <summary>С какого момента RAS-соединение подключено, а его интерфейса в системе нет; null — интерфейс есть.</summary>
    public DateTimeOffset? AdapterMissingSinceUtc { get; set; }

    public IReadOnlyList<uint> VpnDns { get; set; } = [];

    public DateTimeOffset? SessionStartedUtc { get; set; }

    public RasStatistics? Statistics { get; set; }

    public bool Verified { get; set; }

    public bool EverConnected { get; set; }

    public bool Dialing { get; set; }

    /// <summary>
    /// Пользователь положил этот туннель вручную, не трогая настройки. Живёт до общего «Подключить»
    /// и до перезапуска службы: в настройках такого признака нет, роль профиля остаётся прежней.
    /// </summary>
    public bool Paused { get; set; }

    /// <summary>Дозвон хотя бы раз завершился в нынешнем цикле подключения — успехом или отказом.</summary>
    public bool DialSettled { get; set; }

    /// <summary>Когда начался последний дозвон: по нему очередь отпускает туннель, который завис.</summary>
    public DateTimeOffset? DialStartedUtc { get; set; }

    public DateTimeOffset? AnyConnectStartedUtc { get; set; }

    public int DialGeneration { get; set; }

    /// <summary>Неудачные попытки подряд: растёт до успешной проверки и задаёт паузу перед следующим дозвоном.</summary>
    public int DialAttempt { get; set; }

    public string? PreviousTimeoutTrace { get; set; }
    public int ConsecutiveDialTimeouts { get; set; }

    /// <summary>Проверки готовности, не пройденные подряд: сбрасывается только успешной проверкой или командой пользователя.</summary>
    public int VerifyFailures { get; set; }

    /// <summary>Проба готовности идёт в фоновой задаче: очередь актора её не ждёт.</summary>
    public bool Verifying { get; set; }

    /// <summary>Поколение проверки: ответ пробы прежнего сеанса не применяется к нынешнему.</summary>
    public int VerifyGeneration { get; set; }

    /// <summary>
    /// Пробы текущего сеанса, не прошедшие подряд. Сеанс RAS живой, и сервер мог просто не успеть
    /// отпустить прежнюю сессию, поэтому первая неудачная проба его не рвёт: рвёт только исчерпанный счёт.
    /// </summary>
    public int VerifyProbeFailures { get; set; }

    /// <summary>
    /// Когда соединение оборвалось без разрыва с нашей стороны (пропал Wi-Fi, оборвалась сеть). Сервер такого обрыва
    /// не видит и держит прежний сеанс до своей проверки связи, поэтому пробы нового сеанса ждут дольше обычного
    /// (<see cref="Coordinator.ServerHoldWindow"/>). Переживает разрыв и новый дозвон, снимается успешной проверкой.
    /// </summary>
    public DateTimeOffset? UncleanDropUtc { get; set; }

    /// <summary>Время следующей пробы готовности внутри текущего сеанса.</summary>
    public DateTimeOffset NextVerifyAt { get; set; }

    /// <summary>Когда для этого туннеля последний раз запускался детектор конфликтов (неудачная проверка).</summary>
    public DateTimeOffset LastConflictProbeUtc { get; set; }

    /// <summary>Что сервер предъявил по TLS в последней пробе; null — пробы не было или сервер не отвечает по TLS.</summary>
    public ServerCertificateFacts? ServerCertificate { get; set; }

    /// <summary>Служба сейчас скачивает недостающий промежуточный сертификат сервера.</summary>
    public bool IntermediateFetchRunning { get; set; }

    /// <summary>Лист, для которого последний раз скачивался промежуточный сертификат, когда и с каким итогом.</summary>
    public string? IntermediateFetchThumbprint { get; set; }

    public DateTimeOffset IntermediateFetchUtc { get; set; }

    public bool IntermediateFetchInstalled { get; set; }

    /// <summary>
    /// Узлы, к которым Windows ходит за списком отзыва сертификата сервера. Защита обязана их пропускать,
    /// иначе исправный сертификат отклоняется. Набор переживает перезапуск службы (кеш серверов).
    /// </summary>
    public IReadOnlyList<string> RevocationHosts { get; set; } = [];

    /// <summary>
    /// Повтор после открытия адресов проверки отзыва уже использован. Одна попытка даётся сама: адрес
    /// открылся только что, и прежний отказ к ней не относится. Дальше — обычная остановка повторов.
    /// </summary>
    public bool RevocationRetryUsed { get; set; }

    /// <summary>
    /// Сколько автоматических повторов уже дано после отказа 734 (согласование PPP прервано). Этот код бывает
    /// и при неверном способе входа, и при обрыве ненадёжного канала: первые повторы идут сами, и только
    /// повторяющийся отказ останавливает повторы до действия пользователя. Сбрасывается успешным подключением.
    /// </summary>
    public int LcpTerminatedRetries { get; set; }

    /// <summary>
    /// Сервер, протокол или данные входа изменены, а соединение поднято со старыми: его нужно разорвать.
    /// Флаг держится, пока разрыв не удался: иначе сбой RasHangUp при сохранении настроек оставил бы старое
    /// соединение навсегда - обычная сверка видит поднятый туннель и не трогает его.
    /// </summary>
    public bool ReconnectRequired { get; set; }

    /// <summary>
    /// Сеанс решено разорвать (проверка не пройдена, соединение зависло), а RasHangUp отказал. Неудача уже
    /// засчитана и пауза до дозвона назначена: сверка повторяет только разрыв, а сеанс не проверяется и не
    /// контролируется заново - иначе каждая следующая проба снова засчитывала бы ту же неудачу.
    /// </summary>
    public bool HangUpPending { get; set; }

    /// <summary>
    /// Когда повторить подключение после отказа по сертификату сервера; null - такого ожидания нет. Пока срок не
    /// подошёл, туннель стоит с <see cref="BlockingError"/>, как при любой остановке (см. Coordinator.CertificateRetry).
    /// </summary>
    public DateTimeOffset? CertificateRetryAt { get; set; }

    /// <summary>Когда сервер последний раз отклонён по сертификату: от него считается наименьшая пауза до повтора.</summary>
    public DateTimeOffset CertificateRefusedUtc { get; set; }

    /// <summary>Отказы по сертификату сервера подряд: задают паузу до следующей попытки.</summary>
    public int CertificateRefusals { get; set; }

    /// <summary>
    /// Основная сеть, в которой начался отклонённый дозвон; null - с тех пор сеть пропадала или компьютер спал.
    /// Другая сеть - повод повторить раньше срока: чужой сертификат мог предъявить не сервер, а сама сеть.
    /// </summary>
    public string? CertificateRefusalNetwork { get; set; }

    /// <summary>Текст отказа по сертификату без времени следующей попытки.</summary>
    public string? CertificateRefusalText { get; set; }

    public bool CertificateProbeRunning { get; set; }

    public int CertificateProbeGeneration { get; set; }

    public DateTimeOffset LastCertificateProbeUtc { get; set; }

    public int FailedDialsSinceResolve { get; set; }

    public DateTimeOffset NextDialAt { get; set; }

    public ErrorCategory BlockingError { get; set; }

    public ErrorCategory LastErrorCategory { get; set; }

    public string? LastErrorText { get; set; }

    public int? LastErrorCode { get; set; }

    public bool PasswordRequired { get; set; }

    /// <summary>VPN разорван другой программой или из меню сети Windows; сбрасывается командой пользователя.</summary>
    public bool ExternallyDisconnected { get; set; }

    /// <summary>
    /// Когда служба сама последний раз разрывала соединение этой записи. Её RasHangUp пишет в журнал RasClient
    /// тот же код 631, что и отключение пользователем: свой разрыв нельзя принять за чужой.
    /// </summary>
    public DateTimeOffset? LastOwnHangUpUtc { get; set; }

    /// <summary>Сколько тиков подряд соединение стоит в «подключается»: RAS пересогласует канал, это ещё не обрыв.</summary>
    public int ConnectingTicks { get; set; }

    /// <summary>Сколько опросов состояния RAS подряд не удалось: после нескольких соединение считается потерянным.</summary>
    public int StatusFailures { get; set; }

    /// <summary>Сеанс помощника AnyConnect: от запуска процесса до его завершения.</summary>
    public AnyConnectLink? AnyConnect { get; set; }

    /// <summary>Параметры сеанса шлюза AnyConnect (сети, DNS, суффиксы); null — сеанса нет.</summary>
    public SessionInfo? Session { get; set; }

    /// <summary>Текущий запрос входа помощника: окно SSO или форма шлюза.</summary>
    public SignInPromptDto? SignIn { get; set; }

    /// <summary>Ожидание освобождения имени после выхода прежнего движка SSH.</summary>
    public Task<string>? SshInterfacePreparation { get; set; }

    /// <summary>Процесс движка «VPN поверх SSH»: от запуска до завершения.</summary>

    public Task? WaitingForSshExit { get; set; }
    public uint HelperStarts { get; set; }
    public SshTunnelLink? Ssh { get; set; }

    /// <summary>Туннель поднят: соединение RAS, установленный сеанс AnyConnect или готовый адаптер движка SSH.</summary>
    public bool IsUp => Connection is not null || AnyConnect is { Established: true } || Ssh is { Ready: true };

    /// <summary>Есть что разрывать: соединение RAS, живой процесс-помощник или процесс движка SSH.</summary>
    public bool HasSession => IsUp || AnyConnect is not null || Ssh is not null;

    /// <summary>Туннель поднят и интерфейс найден: только тогда на него можно ставить маршруты.</summary>
    public ulong? Luid => IsUp && Adapter is { IsUp: true, Addresses.Count: > 0 } adapter ? adapter.Luid : null;

    /// <summary>Проверенный сеанс не короче этого времени считается устойчивым: только он сбрасывает счётчики попыток.</summary>
    public static readonly TimeSpan StableSession = TimeSpan.FromSeconds(60);

    /// <summary>
    /// Сеанс был проверен и продержался достаточно долго. Обрыв такого сеанса — случайность, и следующий
    /// дозвон начинается заново; обрыв короткого сеанса означает, что подключение не работает, и пауза растёт.
    /// </summary>
    public bool WasStableSession(DateTimeOffset now) =>
        Verified && SessionStartedUtc is { } started && now - started >= StableSession;

    /// <summary>Счётчики повторов обнуляются: подключение работало или так решил пользователь.</summary>
    public void ResetRetries()
    {
        PreviousTimeoutTrace = null;
        ConsecutiveDialTimeouts = 0;
        DialAttempt = 0;
        VerifyFailures = 0;
        CertificateRefusals = 0;
    }

    public void ResetConnection(DateTimeOffset now)
    {
        var stable = WasStableSession(now);
        Connection = null;
        HangUpPending = false;
        Session = null;
        Adapter = null;
        AdapterMissingSinceUtc = null;
        ResetVerification();
        SessionStartedUtc = null;
        Statistics = null;
        ConnectingTicks = 0;
        StatusFailures = 0;
        NextDialAt = now;
        if (stable)
        {
            ResetRetries();
        }
    }

    /// <summary>Пробы прежнего сеанса больше не влияют на состояние и не мешают проверке нового.</summary>
    public CancellationTokenSource? VerificationCancellation { get; set; }

    /// <summary>Проба контроля работающего сеанса идёт в фоновой задаче (см. Coordinator.LinkWatch).</summary>
    public bool LinkWatchRunning { get; set; }

    public TunnelQuality Quality { get; private set; } = new();

    /// <summary>Пробы контроля, не прошедшие подряд.</summary>
    public int LinkWatchFailures { get; set; }

    public DateTimeOffset NextLinkWatchAt { get; set; }

    /// <summary>Сколько байт было принято от сервера при прошлой проверке: рост означает, что связь есть.</summary>
    public ulong? LinkWatchReceived { get; set; }

    /// <summary>
    /// Когда счётчик принятых байт последний раз вырос (монотонное время) и сколько к тому моменту было отправлено.
    /// Только для журнала: растущая отправка при стоящем приёме означает потерю пути или молчащий сервер, а стоящие
    /// оба счётчика - причину на самом компьютере.
    /// </summary>
    public (long Timestamp, ulong Sent)? ReceivedGrew { get; set; }

    /// <summary>Отменяет пробы контроля прежнего сеанса.</summary>
    public CancellationTokenSource? LinkWatchCancellation { get; set; }

    public void ResetVerification()
    {
        Quality = new();
        LinkWatchCancellation?.Cancel();
        LinkWatchCancellation?.Dispose();
        LinkWatchCancellation = null;
        LinkWatchRunning = false;
        LinkWatchFailures = 0;
        NextLinkWatchAt = default;
        LinkWatchReceived = null;
        VerificationCancellation?.Cancel();
        VerificationCancellation?.Dispose();
        VerificationCancellation = null;
        VerifyGeneration = 0;
        Verifying = false;
        Verified = false;
        VerifyProbeFailures = 0;
        NextVerifyAt = default;
    }
}

/// <summary>Живой процесс-помощник AnyConnect. Поколение отсекает события прежних процессов.</summary>
internal sealed class AnyConnectLink(IAnyConnectSession session, int generation)
{
    public IAnyConnectSession Session { get; } = session;

    public int Generation { get; } = generation;

    public ITimer? DeadlineTimer { get; set; }
    public DateTimeOffset? ParametersReceivedUtc { get; set; }
    public bool Established { get; set; }

    public ulong Luid { get; set; }

    public string? ClientVersion { get; set; }

    /// <summary>
    /// С какого момента помощник работает сам, без ответа пользователя: запуск или ответ на запрос входа.
    /// От него считается срок, за который сеанс должен подняться.
    /// </summary>
    public DateTimeOffset ProgressUtc { get; set; }

    /// <summary>Таймер контроля молчания поднятого сеанса: по нему зависший помощник замечается без сверки.</summary>
    public ITimer? StatsTimer { get; set; }

    /// <summary>
    /// С какого момента молчание поднятого сеанса означает зависший помощник: статистика (каждые ~2 с) и другие
    /// события помощника отодвигают срок. Настенное время: при переводе часов назад сдвигается вместе с остальными.
    /// </summary>
    public DateTimeOffset SilenceDeadlineUtc { get; set; }

    /// <summary>
    /// Когда служба в последний раз проверяла молчание. Большой промежуток с прошлой проверки - сон компьютера, скачок
    /// часов вперёд или занятая очередь актора: служба сама не наблюдала, и молчание помощника тогда не улика.
    /// </summary>
    public DateTimeOffset StatsCheckUtc { get; set; }

    /// <summary>Адреса шлюза, разрешённые по запросу помощника (перенаправление на другой узел кластера).</summary>
    public List<uint> ResolvedAddresses { get; } = [];

    /// <summary>Имена узлов шлюза, которые помощник просил разрешить: их число ограничено.</summary>
    public HashSet<string> NodeHosts { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, HashSet<uint>> NodeAddresses { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Порты TLS узлов шлюза помимо порта профиля: перенаправление на узел с другим портом.</summary>
    public SortedSet<ushort> GatewayTcpPorts { get; } = [];

    /// <summary>Порты UDP шлюза помимо порта профиля: порт DTLS, назначенный шлюзом.</summary>
    public SortedSet<ushort> GatewayUdpPorts { get; } = [];

    /// <summary>DNS-серверы шлюза из локальной сети: убраны из DNS туннеля (локальная сеть важнее), о них - предупреждение.</summary>
    public IReadOnlyList<uint> DnsLanConflicts { get; set; } = [];

    /// <summary>
    /// DNS-серверы шлюза под ручным правилом пользователя с другой целью при «Ручные правила важнее сетей шлюза»:
    /// убраны из DNS туннеля (правило важнее), о них - предупреждение.
    /// </summary>
    public IReadOnlyList<uint> DnsRuleConflicts { get; set; } = [];
}

/// <summary>Адрес, закреплённый за целью правилом для домена, и срок его действия.</summary>
/// <summary>
/// Закрепление адреса за целью. Суффикс — правило, которое его создало: по нему закрепление отзывается,
/// когда правило исчезло или сменило цель.
/// </summary>
/// <param name="Warm">Закрепление заранее (адрес веб-проверки интернета Windows): клиентам не выдано, его можно вытеснить.</param>
/// <param name="LingerUntilUtc">
/// Основной срок (TTL ответа DNS) истёк, но закрепление держится до этого времени ради уже открытых соединений
/// (запас для UDP/QUIC или живое соединение TCP); default - продления нет. См. Coordinator.DropExpiredPins.
/// </param>
internal readonly record struct PinnedRoute(Core.Policy.RouteTarget Target, DateTimeOffset ExpiresUtc, string Suffix, Guid? LeaseId = null, bool Warm = false, string? Name = null, string? Origin = null, DateTimeOffset LingerUntilUtc = default);
