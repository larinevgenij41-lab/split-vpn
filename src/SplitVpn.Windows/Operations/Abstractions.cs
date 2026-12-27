using SplitVpn.Core.Net;
using SplitVpn.Core.Protection;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Windows.Dns;
using SplitVpn.Windows.Net;
using SplitVpn.Windows.Ras;

namespace SplitVpn.Windows.Operations;

// Узкие интерфейсы системных операций: координатор службы работает только через них,
// тесты подменяют их фейками с внедрением отказов.

public interface INetInventory
{
    NetSnapshot Capture();

    /// <summary>DNS от DHCP из реестра — не меняется, когда на интерфейсе стоит наш loopback.</summary>
    IReadOnlyList<uint> DhcpDnsServers(Guid interfaceGuid);
}

public interface IRouteOps
{
    RouteApplyResult Reconcile(IReadOnlyCollection<RouteKey> desired, Action<int, int>? progress = null);
}

public interface IWfpOps : IDisposable
{
    /// <summary>Атомарно заменяет переданные группы; возвращает число объектов WFP в каждой изменённой группе.</summary>
    IReadOnlyDictionary<FilterGroup, int> ReplaceGroups(IReadOnlyDictionary<FilterGroup, IReadOnlyList<FilterSpec>> groups, Action<int, int>? progress = null);

    /// <summary>
    /// Число установленных объектов WFP по группам: расхождение означает изменение извне. Без includeDirect
    /// группа Direct в ответ не входит: её десятки тысяч фильтров считаются только перечислением всех фильтров
    /// системы, а это около 300 мс. Значение -1 означает изменение набора ID при полной сверке:
    /// группа требует восстановления даже при прежнем количестве объектов.
    /// </summary>
    IReadOnlyDictionary<FilterGroup, int> InstalledCounts(bool includeDirect);

    /// <summary>Удаляет все объекты провайдера (фильтры, sublayer, провайдер).</summary>
    void RemoveAll(Action<int, int>? progress = null);

    /// <summary>Переоткрыть сессию BFE после ошибки или перезапуска службы BFE.</summary>
    void Reopen();
}

public interface IDnsOps
{
    string ReadNameServer(Guid interfaceGuid);

    InterfaceDnsBackup Capture(Guid interfaceGuid, InterfaceDnsBackup? previous);

    /// <summary>
    /// Ставит адаптеру посредник. <paramref name="originalV6"/> — исходный IPv6-список DNS (из копии адаптера;
    /// у туннеля DNS целиком наш — пустая строка): по нему наш ::1, оставшийся от прежнего запуска, когда
    /// посредник занимал [::1]:53, отличается от ::1 пользователя и снимается. null — исходный неизвестен.
    /// <paramref name="nameServerV4"/> — IPv4-список (InterfaceDnsOps.ProxyNameServers); null — только 127.0.0.1.
    /// <paramref name="ipv6Known"/> = false — исходный IPv6-список в копии неизвестен (InterfaceDnsBackup.Ipv6Unknown):
    /// IPv6 не трогается, ::1 не ставится.
    /// </summary>
    void ApplyLoopback(Guid interfaceGuid, string? originalV6 = null, string? nameServerV4 = null, bool ipv6Known = true);

    /// <summary>
    /// IPv6-список DNS адаптера соответствует посреднику: если посредник занял [::1]:53, там стоит ::1; если
    /// нет — там нет нашего устаревшего ::1 (см. <paramref name="originalV6"/> у <see cref="ApplyLoopback"/>).
    /// ::1 пользователя (исходный неизвестен или сам ::1) не трогается, адаптер без IPv6 считается совпадающим.
    /// </summary>
    bool Ipv6LoopbackMatches(Guid interfaceGuid, string? originalV6 = null);

    string ReadSearchList(Guid interfaceGuid);

    void SetSearchList(Guid interfaceGuid, string searchList);

    void ClearNameServer(Guid interfaceGuid);

    DnsRestoreOutcome Restore(Guid interfaceGuid, InterfaceDnsBackup? backup);

    void FlushCache();

    /// <summary>IPv6-список DNS адаптера; null — IPv6-настроек нет или они не читаются.</summary>
    string? ReadNameServerV6(Guid interfaceGuid);

    /// <summary>Сбрасывает выбранные списки DNS адаптера на «автоматически» (DHCP). false — IPv6-список не записан.</summary>
    bool ResetToAutomatic(Guid interfaceGuid, bool v4, bool v6);
}

public interface IRasOps
{
    /// <summary>Создаёт или обновляет запись телефонной книги; у каждого профиля своя запись.</summary>
    void SaveEntry(string entryName, ConnectionProfile profile, ReadOnlySpan<char> preSharedKey);

    void DeleteEntry(string entryName);

    /// <summary>Имена всех записей своей телефонной книги.</summary>
    IReadOnlyList<string> EntryNames();

    Task<RasDialResult> DialAsync(string entryName, string userName, ReadOnlyMemory<char> password, string? domain, CancellationToken cancellationToken);

    Task HangUpAsync(RasConnectionHandle handle, CancellationToken cancellationToken);

    RasConnectionStatus GetStatus(RasConnectionHandle handle);

    /// <summary>Активные соединения своей телефонной книги (подхват после перезапуска).</summary>
    IReadOnlyList<RasActiveConnection> FindOwnConnections();

    RasProjection GetProjection(RasConnectionHandle handle);

    RasStatistics? GetStatistics(RasConnectionHandle handle);
}

public interface ISecretOps
{
    char[]? TryLoad(Guid profileId, SecretKind kind = SecretKind.Password);

    void Save(Guid profileId, ReadOnlySpan<char> password, SecretKind kind = SecretKind.Password);

    void Delete(Guid profileId, SecretKind kind = SecretKind.Password);

    bool Contains(Guid profileId, SecretKind kind = SecretKind.Password);

    /// <summary>Секрет записан в хранилище, даже если сейчас не расшифровывается (временный сбой DPAPI).</summary>
    bool IsStored(Guid profileId, SecretKind kind = SecretKind.Password);
}

public interface IResolver
{
    Task<IReadOnlyList<uint>> ResolveAsync(string host, IReadOnlyList<uint> servers, uint? interfaceIndex, CancellationToken cancellationToken);
}

public interface IDnsProxy
{
    DnsProxyConfiguration Configuration { get; set; }

    /// <summary>Приёмник адресов, полученных по правилам для доменов.</summary>
    IPinnedRouteSink? RouteSink { get; set; }

    DnsProxyStats Stats { get; }

    bool IsRunning { get; }

    /// <summary>
    /// Эксклюзивно занимает порт посредника на этих адресах адаптеров и возвращает адреса набора, занятые сейчас
    /// (см. DnsProxyServer.ClaimAdapterAddresses). Только такой адрес служба ставит адаптеру DNS-сервером («свой
    /// адрес, 127.0.0.1»): порт на незанятом адресе мог бы держать чужой процесс. Посредник не запущен - пусто.
    /// </summary>
    IReadOnlyCollection<uint> ClaimAdapterAddresses(IReadOnlyCollection<uint> addresses);

    /// <summary>Освобождает занятые адреса адаптеров, кроме <paramref name="keep"/>; зовётся после записи DNS адаптеров.</summary>
    void ReleaseAdapterAddresses(IReadOnlyCollection<uint> keep);

    void Start();

    void Pin(string name, IReadOnlyList<uint> addresses, TimeSpan? lifetime = null);

    void RetainPins(IEnumerable<string> permanentNames);

    void ClearCache();
}

/// <param name="Refused">
/// Удалённая сторона ответила сбросом (RST). Ответ прошёл весь путь туда и обратно, поэтому для проверки
/// пути это такой же успех, как установленное соединение: сервер VPN может намеренно отклонять отдельные
/// адреса (например, запрет DoH к 1.1.1.1:443), и это не значит, что в туннеле нет интернета.
/// </param>
public sealed record TcpProbeResult(bool Connected, uint? LocalAddress, string? Error, bool Refused = false);

public interface IProbeOps
{
    /// <summary>Проба TCP; localAddress привязывает сокет к адресу туннеля — тогда ответ уходит только через него.</summary>
    Task<TcpProbeResult> TcpAsync(uint remote, ushort port, uint? localAddress, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>
    /// Что за сертификат предъявляет сервер и куда ведёт проверка его отзыва. null — сервер не ответил
    /// по TLS (другой протокол, недоступен). Сеанс не устанавливается: проба только смотрит.
    /// </summary>
    Task<ServerCertificateFacts?> ServerCertificateAsync(uint remote, ushort port, string? host, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>
    /// Скачивает недостающий промежуточный сертификат по ссылкам издателя листа, проверяет, что с ним цепочка
    /// доходит до доверенного корня, и кладёт его в хранилище промежуточных центров сертификации компьютера.
    /// </summary>
    Task<SplitVpn.Windows.Security.IntermediateInstallResult> InstallIntermediateAsync(
        byte[] leafRaw, IReadOnlyList<SplitVpn.Windows.Security.IntermediateSource> sources, uint? interfaceIndex, TimeSpan timeout,
        CancellationToken cancellationToken);

    BestRoute? FindBestRoute(uint destination);
}

/// <summary>Процессы-помощники AnyConnect: один процесс — один сеанс шлюза.</summary>
public interface IAnyConnectOps
{
    /// <summary>
    /// Запускает помощника. События приходят из фонового потока; последнее всегда TerminatedEvent — помощник
    /// прислал его сам или завершился без него.
    /// </summary>
    IAnyConnectSession Start(Action<Core.OpenConnect.HelperEvent> onEvent);

    /// <summary>
    /// Удаляет копии клиентского сертификата, сделанные помощником в хранилище учётной записи SYSTEM: сертификат
    /// больше не выбран ни в одном профиле. Возвращает число удалённых копий.
    /// </summary>
    int RemoveCertificateCopies(string thumbprint) => 0;

    /// <summary>В хранилище SYSTEM уже есть сертификат с этим отпечатком.</summary>
    bool HasCertificateCopy(string thumbprint) => false;
}

public interface IAnyConnectSession : IDisposable
{
    /// <summary>Отправляет команду; false — канал уже закрыт.</summary>
    bool Send(Core.OpenConnect.HelperCommand command);

    /// <summary>
    /// Завершается, когда процесс помощника вышел после <see cref="IDisposable.Dispose"/>: сам (попрощавшись со
    /// шлюзом) или принудительно по истечении срока. До Dispose не завершается.
    /// </summary>
    Task Exited { get; }
}

public enum SecretKind
{
    Password,
    PreSharedKey,

    /// <summary>Закрытый ключ SSH подключения «VPN поверх SSH».</summary>
    SshPrivateKey,
}

/// <summary>Процесс движка «VPN поверх SSH»: один процесс - один туннель.</summary>
public interface ISshTunnelOps
{
    /// <summary>Полный путь к программе движка; null - файла нет (подключение не поднимается, фильтры по приложению не строятся).</summary>
    string? EnginePath { get; }

    /// <summary>Подготавливает адаптер и возвращает свободное имя для нового процесса.</summary>
    Task<string> PrepareInterfaceAsync(string name);

    /// <summary>
    /// Запускает движок и передаёт ему настройки с ключом. Ключ нужен только на время вызова: вызывающий затирает
    /// его сразу после. События приходят из фоновых потоков; последнее всегда <see cref="SshTunnelExited"/>.
    /// </summary>
    ISshTunnelSession Start(Core.SshTunnel.SingBoxParameters parameters, ReadOnlySpan<char> privateKey, Action<SshTunnelEvent> onEvent);

    /// <summary>Проверяет конфигурацию штатным парсером движка без запуска туннеля.</summary>
    Task<bool> CanReadKeyAsync(Core.SshTunnel.SingBoxParameters parameters, string privateKey, CancellationToken cancellationToken);

    (ulong Sent, ulong Received)? GetCounters(ulong luid) => null;

    /// <summary>Завершает процессы движка из каталога программы, оставшиеся без присмотра. Возвращает их число.</summary>
    int StopLeftovers() => 0;

    /// <summary>
    /// Проверка связи через туннель: запрос DNS по TCP к одному из серверов через интерфейс туннеля, напрямую -
    /// без посредника и его кеша. true - пришёл ответ на этот запрос.
    /// </summary>
    Task<bool> ProbeAsync(IReadOnlyList<System.Net.IPEndPoint> dnsServers, uint? interfaceIndex, CancellationToken cancellationToken);
}

public interface ISshTunnelSession : IDisposable
{
    /// <summary>Состояние внешнего TCP-соединения процесса с сервером SSH; null, если таблица недоступна.</summary>
    bool? HasEstablishedTransport() => null;

    /// <summary>Завершается, когда процесс движка вышел (сам или после <see cref="IDisposable.Dispose"/>): с ним исчезает адаптер.</summary>
    Task Exited { get; }
}

public abstract record SshTunnelEvent;

/// <summary>Адаптер движка появился, ему заданы адрес, MTU и метрика.</summary>
public sealed record SshTunnelReady(ulong Luid) : SshTunnelEvent;

/// <summary>Строка вывода движка. Может содержать адрес сервера и имя пользователя: в журнал - только через скрытие.</summary>
public sealed record SshTunnelLog(string Line) : SshTunnelEvent;

/// <summary>Процесс движка завершился; <paramref name="Failure"/> - причина, если она известна службе.</summary>
public sealed record SshTunnelExited(int? ExitCode, string? Failure) : SshTunnelEvent;
