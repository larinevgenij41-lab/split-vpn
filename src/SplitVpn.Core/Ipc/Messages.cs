using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using SplitVpn.Core.Geo;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;
using SplitVpn.Core.Update;

namespace SplitVpn.Core.Ipc;

public static class IpcNames
{
    /// <summary>
    /// Основа имени канала. Сам канал службы — со случайным суффиксом, который служба при каждом запуске
    /// пишет в HKLM (менять его могут только администраторы): имя с постоянным значением обычный
    /// пользователь занял бы до запуска службы и оставил её без управления. Без записи в реестре
    /// (служба до 0.9.6) клиент идёт по этому имени — сервер канала всё равно сверяется с SCM.
    /// </summary>
    public const string PipeName = "SplitVpn.Control";

    // 7: выключатель отдельного туннеля и порядок подключений (SetTunnelPaused, SetProfileOrder).
    // 8: подробный журнал и архив для разбора (SetVerboseLogging, CollectDiagnostics, ReadDiagnosticsChunk).
    // 9: подтверждённое сохранение привязанных секретов при редактировании подключения.
    // 10: подключение «VPN поверх SSH» - закрытый ключ в запросе сохранения подключения.
    public const int ContractVersion = 10;

    public const string RegistryKey = @"Software\SplitVpn";

    public const string PipeNameValue = "ControlPipe";

    public static string NewPipeName() =>
        PipeName + "." + Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));

    /// <summary>Имя канала для клиентов; пишет служба от SYSTEM.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static void PublishPipeName(string name)
    {
        using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
        using var key = root.CreateSubKey(RegistryKey, writable: true);
        key.SetValue(PipeNameValue, name, Microsoft.Win32.RegistryValueKind.String);
    }

    /// <summary>Имя канала запущенной службы; значения нет или оно не наше — основное имя.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static string CurrentPipeName()
    {
        try
        {
            using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
            using var key = root.OpenSubKey(RegistryKey);
            return key?.GetValue(PipeNameValue) is string name && name.StartsWith(PipeName + ".", StringComparison.Ordinal) ? name : PipeName;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException or UnauthorizedAccessException)
        {
            return PipeName;
        }
    }
}

/// <summary>Запросы UI к службе. Служба принимает только эти типы (белый список).</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(GetStatusRequest), "getStatus")]
[JsonDerivedType(typeof(GetEventsRequest), "getEvents")]
[JsonDerivedType(typeof(GetLeakAuditRequest), "getLeakAudit")]
[JsonDerivedType(typeof(GetAdaptersRequest), "getAdapters")]
[JsonDerivedType(typeof(GetSettingsRequest), "getSettings")]
[JsonDerivedType(typeof(SettingsHistoryRequest), "settingsHistory")]
[JsonDerivedType(typeof(HistoricalSettingsRequest), "historicalSettings")]
[JsonDerivedType(typeof(SaveSettingsRequest), "saveSettings")]
[JsonDerivedType(typeof(SaveConnectionRequest), "saveConnection")]
[JsonDerivedType(typeof(SetPasswordRequest), "setPassword")]
[JsonDerivedType(typeof(SetPreSharedKeyRequest), "setPreSharedKey")]
[JsonDerivedType(typeof(ConnectRequest), "connect")]
[JsonDerivedType(typeof(DisconnectRequest), "disconnect")]
[JsonDerivedType(typeof(SetProfileRoleRequest), "setProfileRole")]
[JsonDerivedType(typeof(SetTunnelPausedRequest), "setTunnelPaused")]
[JsonDerivedType(typeof(SetProfileOrderRequest), "setProfileOrder")]
[JsonDerivedType(typeof(TestProfileRequest), "testProfile")]
[JsonDerivedType(typeof(CheckAddressRequest), "checkAddress")]
[JsonDerivedType(typeof(GeoUpdateNowRequest), "geoUpdateNow")]
[JsonDerivedType(typeof(GeoImportRequest), "geoImport")]
[JsonDerivedType(typeof(GeoRollbackRequest), "geoRollback")]
[JsonDerivedType(typeof(GeoAcceptPendingRequest), "geoAcceptPending")]
[JsonDerivedType(typeof(GeoRejectPendingRequest), "geoRejectPending")]
[JsonDerivedType(typeof(GeoClearSkippedRequest), "geoClearSkipped")]
[JsonDerivedType(typeof(CheckUpdateRequest), "checkUpdate")]
[JsonDerivedType(typeof(DownloadUpdateRequest), "downloadUpdate")]
[JsonDerivedType(typeof(InstallUpdateRequest), "installUpdate")]
[JsonDerivedType(typeof(UpdateStartedRequest), "updateStarted")]
[JsonDerivedType(typeof(SkipUpdateRequest), "skipUpdate")]
[JsonDerivedType(typeof(ExportReportRequest), "exportReport")]
[JsonDerivedType(typeof(RecoverNetworkRequest), "recoverNetwork")]
[JsonDerivedType(typeof(SetVerboseLoggingRequest), "setVerboseLogging")]
[JsonDerivedType(typeof(CollectDiagnosticsRequest), "collectDiagnostics")]
[JsonDerivedType(typeof(ReadDiagnosticsChunkRequest), "readDiagnosticsChunk")]
[JsonDerivedType(typeof(BeginSignInRequest), "beginSignIn")]
[JsonDerivedType(typeof(CancelSignInRequest), "cancelSignIn")]
[JsonDerivedType(typeof(SsoNavigationRequest), "ssoNavigation")]
[JsonDerivedType(typeof(SubmitAuthFormRequest), "submitAuthForm")]
[JsonDerivedType(typeof(GetServerNetworksRequest), "getServerNetworks")]
public abstract record IpcRequest
{
    public int ContractVersion { get; init; } = IpcNames.ContractVersion;
    /// <summary>Содержит ли запрос секрет: такие запросы не журналируются целиком.</summary>
    [JsonIgnore]
    public virtual bool ContainsSecret => false;
}

public sealed record GetStatusRequest : IpcRequest;

/// <summary>
/// Страница сетей шлюза AnyConnect с позиции <paramref name="Offset"/>: в состоянии туннеля их только первые
/// <see cref="ServerNetworksDto.MaxStatusNetworks"/>. Ответ — <see cref="ServerNetworksPageDto"/>. Запрос добавлен без смены
/// версии договора: служба прежних версий отвечает «неизвестный запрос», а её состояние и так несёт полный список.
/// </summary>
public sealed record GetServerNetworksRequest(Guid ProfileId, int Offset) : IpcRequest;

/// <summary>Страница сетей шлюза: не больше <see cref="MaxPage"/> записей и общее число сетей сеанса.</summary>
public sealed record ServerNetworksPageDto(int Offset, int Total, IReadOnlyList<string> Networks)
{
    public const int MaxPage = 1024;
}

/// <summary>Пользователь готов войти в шлюз AnyConnect: служба запускает помощник и присылает запрос входа.</summary>
public sealed record BeginSignInRequest(Guid ProfileId) : IpcRequest;

/// <summary>Окно входа закрыто: вход отменяется, туннель ждёт следующей попытки.</summary>
public sealed record CancelSignInRequest(Guid ProfileId, Guid RequestId) : IpcRequest;

/// <summary>
/// Навигация встроенного браузера при SAML SSO: адрес страницы и cookie шлюза (только его хоста).
/// Среди cookie — токен входа, поэтому запрос секретный.
/// </summary>
public sealed record SsoNavigationRequest(Guid ProfileId, Guid RequestId, string Uri, IReadOnlyList<SsoCookie> Cookies) : IpcRequest
{
    public override bool ContainsSecret => true;

    public override string ToString() => $"SsoNavigationRequest {{ ProfileId = {ProfileId}, RequestId = {RequestId}, Cookies = *** }}";
}

public sealed record SsoCookie(string Name, string Value);

/// <summary>Ответ на форму шлюза (группа, логин, пароль, код): значения по имени поля.</summary>
public sealed record SubmitAuthFormRequest(Guid ProfileId, Guid RequestId, IReadOnlyDictionary<string, string> Values, bool Cancel) : IpcRequest
{
    public override bool ContainsSecret => true;

    public override string ToString() => $"SubmitAuthFormRequest {{ ProfileId = {ProfileId}, RequestId = {RequestId}, Cancel = {Cancel}, Values = *** }}";
}

public sealed record GetEventsRequest(long SinceId) : IpcRequest;

public sealed record GetAdaptersRequest : IpcRequest;

public sealed record GetLeakAuditRequest : IpcRequest;

public sealed record LeakAudit(IReadOnlyList<string> Lines);

public sealed record GetSettingsRequest : IpcRequest;

public sealed record SettingsHistoryRequest : IpcRequest;
public sealed record HistoricalSettingsRequest(Guid Id) : IpcRequest;
public sealed record SettingsVersion(Guid Id, DateTimeOffset SavedUtc)
{
    public override string ToString() => SavedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture);
}

public sealed record SaveSettingsRequest(AppSettings Settings, string? ExpectedRevision = null) : IpcRequest;

/// <summary>Сохраняет профиль и изменённые секреты одним действием актора, до запуска дозвона.</summary>
/// <param name="ReuseCredentialsFrom">Прежняя привязка, для которой пользователь подтвердил повторное использование секретов.
/// Служба проверяет её актуальность; null сохраняет прежнее поведение сброса секретов при смене привязки.</param>
/// <param name="SshPrivateKey">Содержимое файла закрытого ключа SSH для «VPN поверх SSH»; null - ключ не меняется,
/// пустая строка - удалить сохранённый.</param>
public sealed record SaveConnectionRequest(AppSettings Settings, Guid ProfileId, string? Password, string? PreSharedKey,
    ConnectionProfile? ReuseCredentialsFrom = null, string? SshPrivateKey = null, string? ExpectedRevision = null) : IpcRequest
{
    public override bool ContainsSecret => true;
    public override string ToString() => $"SaveConnectionRequest {{ ProfileId = {ProfileId}, Secrets = *** }}";
}

public sealed record SetPasswordRequest(Guid ProfileId, string Password) : IpcRequest
{
    public override bool ContainsSecret => true;

    public override string ToString() => $"SetPasswordRequest {{ ProfileId = {ProfileId}, Password = *** }}";
}

public sealed record ConnectRequest(Guid? ProfileId, string? Password) : IpcRequest
{
    public override bool ContainsSecret => Password is not null;

    public override string ToString() => $"ConnectRequest {{ ProfileId = {ProfileId}, Password = {(Password is null ? "null" : "***")} }}";
}

public sealed record SetPreSharedKeyRequest(Guid ProfileId, string Key) : IpcRequest
{
    public override bool ContainsSecret => true;
    public override string ToString() => $"SetPreSharedKeyRequest {{ ProfileId = {ProfileId}, Key = *** }}";
}

public sealed record DisconnectRequest(bool KeepProtection) : IpcRequest;

/// <summary>Сменить роль подключения: опорное, дополнительное или выключенное.</summary>
public sealed record SetProfileRoleRequest(Guid ProfileId, ProfileRole Role) : IpcRequest;

/// <summary>
/// Положить или поднять один туннель прямо сейчас, не трогая настройки. В отличие от смены роли
/// на «Выключено», профиль остаётся включённым и назначенные ему цели не осиротеют.
/// </summary>
public sealed record SetTunnelPausedRequest(Guid ProfileId, bool Paused) : IpcRequest;

/// <summary>Переставить подключения: порядок списка задаёт и вид на экране, и очерёдность подъёма.</summary>
public sealed record SetProfileOrderRequest(IReadOnlyList<Guid> Order) : IpcRequest;

public sealed record TestProfileRequest(Guid ProfileId) : IpcRequest;

public sealed record CheckAddressRequest(string Query) : IpcRequest;

/// <summary>
/// Запрос к одному из автообновляемых списков адресов. Без указания списка речь о RU-базе: так старые
/// клиенты и сохранённые команды продолжают работать.
/// </summary>
public abstract record GeoListRequest : IpcRequest
{
    public GeoListKind List { get; init; } = GeoListKind.Geo;
}

public sealed record GeoUpdateNowRequest : GeoListRequest;

public sealed record GeoImportRequest(string Content) : GeoListRequest;

public sealed record GeoRollbackRequest : GeoListRequest;

public sealed record GeoAcceptPendingRequest(string? ExpectedRevision) : GeoListRequest;

public sealed record GeoRejectPendingRequest(string? ExpectedRevision) : GeoListRequest;

public sealed record GeoClearSkippedRequest : GeoListRequest;

/// <summary>Проверить обновление немедленно: срок следующей проверки и лимитная сеть не учитываются.</summary>
public sealed record CheckUpdateRequest : IpcRequest;

/// <summary>Скачать найденный установщик, когда автозагрузка выключена.</summary>
public sealed record DownloadUpdateRequest(string Version) : IpcRequest;

/// <summary>
/// Приготовить установку: служба заново сверяет контрольную сумму скачанного установщика и отдаёт
/// готовую командную строку msiexec. Запускает её интерфейс с правами администратора — он же
/// закрывается следом, освобождая свои файлы для замены.
/// </summary>
public sealed record InstallUpdateRequest(string Version) : IpcRequest;

/// <summary>
/// Интерфейс сообщает, что установщик запущен, и передаёт его номер процесса: служба дожидается
/// кода завершения, если MSI не успеет её остановить. Ноль — запуск не состоялся (отказ в UAC).
/// </summary>
public sealed record UpdateStartedRequest(int ProcessId) : IpcRequest
{
    public Guid? AttemptId { get; init; }
}

/// <summary>Больше не предлагать эту версию автоматически; пустая строка снимает пропуск.</summary>
public sealed record SkipUpdateRequest(string Version) : IpcRequest;

public sealed record ExportReportRequest(bool MaskPersonalData) : IpcRequest;

public sealed record RecoverNetworkRequest : IpcRequest;

/// <summary>Подробный журнал на указанное число минут (не больше суток); 0 — выключить. Ответ — срок или null.</summary>
public sealed record SetVerboseLoggingRequest(int Minutes) : IpcRequest;

/// <summary>
/// Собрать часть службы для архива разбора: журналы, снимки состояния и сети, журналы интерфейса всех
/// пользователей. Ответ — <see cref="DiagnosticsPackageDto"/>; сам архив забирается кусками.
/// </summary>
public sealed record CollectDiagnosticsRequest : IpcRequest
{
    public bool ServiceDirectoryPrefix { get; init; }
}

/// <summary>Кусок собранного архива с указанного смещения. Ответ — <see cref="DiagnosticsChunkDto"/>.</summary>
public sealed record ReadDiagnosticsChunkRequest(string Token, long Offset) : IpcRequest;

/// <summary>Собранный архив службы: как его забрать, размер и контрольная сумма, что собрать не удалось.</summary>
public sealed record DiagnosticsPackageDto(string Token, long Length, string Sha256, IReadOnlyList<string> Problems)
{
    public bool ServiceDirectoryPrefix { get; init; }
}

/// <summary>Кусок архива; Last — последний, после него служба удаляет архив у себя.</summary>
public sealed record DiagnosticsChunkDto(byte[] Data, bool Last);

/// <summary>Ответ службы: успех, код ошибки и результат произвольного типа.</summary>
public sealed record IpcResponse(bool Ok, string? ErrorCode, string? ErrorMessage, JsonElement? Result)
{
    public static IpcResponse Success<T>(T result) =>
        new(true, null, null, JsonSerializer.SerializeToElement(result, JsonDefaults.Compact));

    public static IpcResponse Success() => new(true, null, null, null);

    public static IpcResponse Failure(string code, string message) => new(false, code, message, null);

    public T? ResultAs<T>() => Result is { } element ? element.Deserialize<T>(JsonDefaults.Compact) : default;
}

public static class IpcErrorCodes
{
    public const string BadRequest = "bad-request";
    public const string Denied = "denied";
    public const string InvalidSettings = "invalid-settings";
    public const string NotFound = "not-found";
    public const string Busy = "busy";
    public const string Failed = "failed";
    public const string RecoveryIncomplete = "recovery-incomplete";

    /// <summary>
    /// Идёт дозвон или пробное подключение: изменение настроек отложено, ничего не записано. Приложение повторяет
    /// команду само, пока дозвон не завершится. Добавлено без смены версии контракта: прежнее приложение видит
    /// незнакомый код и показывает текст отказа, как раньше показывало «busy».
    /// </summary>
    public const string DialInProgress = "dial-in-progress";

    /// <summary>
    /// Программа экстренно отключена (StatusDto.EmergencyOff): служба отказывает в командах, которые меняли бы сеть,
    /// подключались или ходили в интернет, с текстом <see cref="EmergencyOffMessage"/>.
    /// </summary>
    public const string EmergencyOff = "emergency-off";

    public const string EmergencyOffMessage = "Программа экстренно отключена: служба ничего не меняет в сети и не подключается. "
        + "Сначала включите программу снова — «Включить программу» в приложении или команда «SplitVpn.Service.exe emergency-on» "
        + "от имени администратора, — затем нажмите «Подключить».";
}

public static class IpcSerializer
{
    public static byte[] SerializeRequest(IpcRequest request) => JsonSerializer.SerializeToUtf8Bytes(request, JsonDefaults.Compact);

    public static byte[] SerializeResponse(IpcResponse response) => JsonSerializer.SerializeToUtf8Bytes(response, JsonDefaults.Compact);

    /// <summary>
    /// Разбор запросов строже общего: null или пропуск поля, которое по аннотациям не может быть null
    /// (saveSettings без settings, setProfileOrder без order), — неверный запрос, а не значения по умолчанию.
    /// Иначе служба сохранила бы настройки по умолчанию, стерев все подключения. Файлы на диске читаются
    /// прежними, нестрогими параметрами (<see cref="JsonDefaults.Options"/>): там null заменяет нормализация.
    /// </summary>
    private static readonly JsonSerializerOptions RequestOptions = new(JsonDefaults.Compact)
    {
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    /// <summary>Разбирает запрос; неизвестный тип, неверный JSON и null в обязательном поле дают null.</summary>
    public static IpcRequest? TryDeserializeRequest(byte[] payload) => TryDeserializeRequest(payload, out _);

    /// <param name="payload">Кадр запроса.</param>
    /// <param name="problem">Почему запрос не принят, если причина известна точнее «неверный запрос»; иначе null.</param>
    public static IpcRequest? TryDeserializeRequest(byte[] payload, out string? problem)
    {
        problem = null;
        try
        {
            using var document = JsonDocument.Parse(payload);
            var request = JsonSerializer.Deserialize<IpcRequest>(payload, RequestOptions);
            var version = document.RootElement.TryGetProperty("contractVersion", out var value)
                && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var parsed) ? parsed : 1;
            if (request is not null && HasNullElement(request, null, 0))
            {
                // Аннотации полей разбор проверяет сам, а элементы списков и значения словарей — нет: «cookies: [null]»
                // или «values: {"x": null}» дошли бы до обработчика и уронили бы его мимо понятного отказа.
                problem = "Неверный запрос: в списке или наборе значений есть пустой элемент (null).";
                return null;
            }

            return request is null ? null : request with { ContractVersion = version };
        }
        catch (JsonException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Есть ли в разобранном запросе null среди элементов списка или значений словаря, которые по аннотациям
    /// null быть не могут. Обход идёт по договору JSON (<see cref="RequestOptions"/>): только те свойства, что
    /// приходят из кадра, а не вычисляемые (<see cref="AppSettings.ActiveProfiles"/> упал бы на таком элементе).
    /// </summary>
    private static bool HasNullElement(object value, NullabilityInfo? declared, int depth)
    {
        if (depth > MaxWalkDepth)
        {
            return false;
        }

        var info = RequestOptions.GetTypeInfo(value.GetType());
        switch (info.Kind)
        {
            case JsonTypeInfoKind.Object:
                foreach (var property in info.Properties)
                {
                    if (property.Get is { } get && get(value) is { } child && HasNullElement(child, MemberNullability(property), depth + 1))
                    {
                        return true;
                    }
                }

                return false;

            case JsonTypeInfoKind.Dictionary when value is System.Collections.IDictionary dictionary:
                return HasNullItem(dictionary.Values, declared?.GenericTypeArguments is { Length: 2 } pair ? pair[1] : null, depth);

            case JsonTypeInfoKind.Enumerable when value is System.Collections.IEnumerable items:
                return HasNullItem(items, declared?.ElementType ?? (declared?.GenericTypeArguments is { Length: 1 } single ? single[0] : null), depth);

            default:
                return false;
        }
    }

    /// <summary>Глубже разбор JSON по умолчанию (MaxDepth) запрос и не прочитал бы.</summary>
    private const int MaxWalkDepth = 64;

    private static bool HasNullItem(System.Collections.IEnumerable items, NullabilityInfo? element, int depth)
    {
        foreach (var item in items)
        {
            if (item is null ? element?.ReadState == NullabilityState.NotNull : HasNullElement(item, element, depth + 1))
            {
                return true;
            }
        }

        return false;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<MemberInfo, NullabilityInfo?> MemberNullabilities = new();

    private static NullabilityInfo? MemberNullability(JsonPropertyInfo property) => property.AttributeProvider switch
    {
        // Контекст аннотаций не потокобезопасен: свой на каждое первое обращение, результат запоминается.
        PropertyInfo member => MemberNullabilities.GetOrAdd(member, m => new NullabilityInfoContext().Create((PropertyInfo)m)),
        FieldInfo member => MemberNullabilities.GetOrAdd(member, m => new NullabilityInfoContext().Create((FieldInfo)m)),
        _ => null,
    };

    public static IpcResponse DeserializeResponse(byte[] payload) =>
        JsonSerializer.Deserialize<IpcResponse>(payload, JsonDefaults.Compact) ?? throw new IpcProtocolException("Пустой ответ службы.");
}

public sealed record StatusWarning(string Code, string Text, string? ActionCode)
{
    /// <summary>Кого касается предупреждение: имя чужого VPN-подключения, туннеля. Нужно для текста ошибки туннеля.</summary>
    public string? Subject { get; init; }

    /// <summary>
    /// Чужое VPN-подключение идёт к тому же серверу, что и это подключение службы: им объясняется ошибка
    /// именно его туннеля. null - сервер другой или не определён.
    /// </summary>
    public Guid? SameServerProfileId { get; init; }
}

public sealed record StatusDto
{
    /// <summary>Текущий этап службы; проценты оценивают этапы, а не оставшееся время.</summary>
    public ServiceProgressDto? Progress { get; init; }

    public int ContractVersion { get; init; }
    public VpnProtocol? Protocol { get; init; }
    public AuthMethod? AuthMethod { get; init; }
    public ConnectionState State { get; init; }

    public Intent Intent { get; init; }

    public bool ProtectionActive { get; init; }

    public bool ProtectionSuspended { get; init; }

    /// <summary>
    /// Программа экстренно отключена (флаг EmergencyOff в HKLM\Software\SplitVpn): служба запущена «пустой» — ничего не
    /// применяет, не подключается и не ходит в сеть, а команды, меняющие это, отклоняет (IpcErrorCodes.EmergencyOff).
    /// Поле добавлено без смены версии договора: прежний интерфейс его не читает, прежняя служба его не присылает (false).
    /// </summary>
    public bool EmergencyOff { get; init; }

    /// <summary>Когда программу экстренно отключили; null — не отключена или время неизвестно.</summary>
    public DateTimeOffset? EmergencyOffSinceUtc { get; init; }

    public OutageMode OutageMode { get; init; }

    /// <summary>Куда идёт «остальной интернет» и RU-база — словами, для интерфейса.</summary>
    public string DefaultTargetName { get; init; } = "";

    public IReadOnlyList<string>? AvailableGroups { get; init; }

    public string GeoTargetName { get; init; } = "";

    /// <summary>Состояние каждого поднимаемого туннеля; опорный первым.</summary>
    public IReadOnlyList<TunnelStatusDto> Tunnels { get; init; } = [];

    public string? ProfileName { get; init; }

    public string? PrimaryAdapterName { get; init; }
    public Guid? PrimaryAdapterId { get; init; }
    public uint? PrimaryGateway { get; init; }

    public string? VpnAddress { get; init; }

    public DateTimeOffset? SessionStartedUtc { get; init; }

    public ulong BytesSent { get; init; }

    public ulong BytesReceived { get; init; }

    public ErrorCategory ErrorCategory { get; init; }

    public string? ErrorText { get; init; }

    public int? ErrorCode { get; init; }

    /// <summary>Расшифровка показанной ошибки: что значит код и что сделать по шагам.</summary>
    public ConnectionErrorHelp? ErrorHelp { get; init; }

    public bool DnsViaProvider { get; init; }

    public bool Ipv6Restricted { get; init; } = true;

    public string? GeoRevision { get; init; }

    public DateTimeOffset? GeoDownloadedUtc { get; init; }

    public int GeoV4Count { get; init; }

    public int GeoV6Count { get; init; }

    public string? GeoPendingRevision { get; init; }

    public string? GeoPendingReason { get; init; }

    public DateTimeOffset? GeoLastCheckUtc { get; init; }

    public DateTimeOffset? GeoNextCheckUtc { get; init; }

    public string? GeoLastResult { get; init; }

    public int GeoSkippedCount { get; init; }

    /// <summary>
    /// Состояние списка обхода блокировок. RU-база описана полями Geo* выше — они остались плоскими,
    /// чтобы не переписывать интерфейс и CLI, а второй список описывается одной записью.
    /// </summary>
    public GeoListStatusDto? Bypass { get; init; }

    public string? TunnelAddress { get; init; }

    public string? ServerAddress { get; init; }

    /// <summary>Обновление самой программы: найденная версия, ход загрузки, готовность к установке.</summary>
    public UpdateStatusDto? Update { get; init; }

    public IReadOnlyList<StatusWarning> Warnings { get; init; } = [];

    /// <summary>До какого момента включён подробный журнал; null — выключен.</summary>
    public DateTimeOffset? VerboseUntilUtc { get; init; }
}

/// <summary>Живой этап работы службы. null в Percent означает ожидание без оценки времени.</summary>
public sealed record ServiceProgressDto
{
    public string Stage { get; init; } = "";
    public int? Percent { get; init; }
    public int? Completed { get; init; }
    public int? Total { get; init; }
    public DateTimeOffset? StartedUtc { get; init; }
    public int ElapsedSeconds { get; init; }
}

/// <summary>Состояние автообновляемого списка адресов для интерфейса.</summary>
public sealed record GeoListStatusDto
{
    public GeoListKind List { get; init; }

    /// <summary>Куда направлены адреса списка, словами: «напрямую», «Нидерланды».</summary>
    public string TargetName { get; init; } = "";

    /// <summary>Список направлен туда же, куда «остальной интернет»: своей цели у него нет.</summary>
    public bool FollowsDefault { get; init; }

    public string? Revision { get; init; }

    public DateTimeOffset? DownloadedUtc { get; init; }

    public int V4Count { get; init; }

    public int V6Count { get; init; }

    public string? PendingRevision { get; init; }

    public string? PendingReason { get; init; }

    public DateTimeOffset? LastCheckUtc { get; init; }

    public DateTimeOffset? NextCheckUtc { get; init; }

    public string? LastResult { get; init; }

    public int SkippedCount { get; init; }
}

public sealed record TunnelStatusDto
{
    public TunnelQualityDto? Quality { get; init; }

    public Guid ProfileId { get; init; }

    public string Name { get; init; } = "";

    public ProfileRole Role { get; init; }

    public VpnProtocol Protocol { get; init; }

    public AuthMethod AuthMethod { get; init; }

    public ConnectionState State { get; init; }

    /// <summary>
    /// Туннель несёт «Остальной интернет» (сам или как участник группы), а не роль «Опорное»: когда лежат все такие
    /// туннели, действует защита при обрыве; DNS по умолчанию идёт через первый поднятый из них.
    /// </summary>
    public bool IsAnchor { get; init; }

    /// <summary>Туннель положен пользователем и не дозванивается. Настройки при этом не менялись.</summary>
    public bool Paused { get; init; }

    public string? VpnAddress { get; init; }

    public string? AdapterName { get; init; }

    public string? ServerAddress { get; init; }

    public DateTimeOffset? SessionStartedUtc { get; init; }

    public ulong BytesSent { get; init; }

    public ulong BytesReceived { get; init; }

    public ErrorCategory ErrorCategory { get; init; }

    public string? ErrorText { get; init; }

    public int? ErrorCode { get; init; }

    /// <summary>Расшифровка ошибки: что значит код и что сделать по шагам. null — ошибки нет.</summary>
    public ConnectionErrorHelp? ErrorHelp { get; init; }

    /// <summary>Сертификат, который предъявляет сервер (виден только у SSTP); null — пробы не было.</summary>
    public ServerCertificateFacts? ServerCertificate { get; init; }

    /// <summary>Шлюз ждёт входа пользователя (SSO или форма); null — не ждёт.</summary>
    public SignInPromptDto? SignIn { get; init; }

    /// <summary>Сети и DNS, присланные шлюзом AnyConnect в текущем сеансе; null — не AnyConnect или сеанса нет.</summary>
    public ServerNetworksDto? ServerNetworks { get; init; }
}

public enum SignInKind
{
    /// <summary>Туннель ждёт, пока пользователь нажмёт «Войти»: помощник ещё не запущен.</summary>
    Required,

    /// <summary>Встроенный браузер на адресе <see cref="SignInPromptDto.Uri"/>.</summary>
    Browser,

    /// <summary>Форма шлюза с полями <see cref="SignInPromptDto.Fields"/>.</summary>
    Form,
}

public enum AuthFieldKind
{
    Text,
    Password,
    Select,
}

public sealed record AuthFieldDto(string Name, string Label, AuthFieldKind Kind, IReadOnlyList<AuthChoiceDto> Choices, string? Value);

public sealed record AuthChoiceDto(string Name, string Label);

public sealed record SignInPromptDto
{
    public Guid RequestId { get; init; }

    public SignInKind Kind { get; init; }

    /// <summary>Хост шлюза: окно входа передаёт службе cookie только этого хоста.</summary>
    public string GatewayHost { get; init; } = "";

    public string? Uri { get; init; }

    public string? Title { get; init; }

    public string? Message { get; init; }

    /// <summary>Ошибка предыдущей попытки (неверный пароль, отказ шлюза).</summary>
    public string? Error { get; init; }

    public IReadOnlyList<AuthFieldDto> Fields { get; init; } = [];

    public DateTimeOffset ExpiresUtc { get; init; }
}

public sealed record ServerNetworksDto
{
    /// <summary>
    /// Сколько сетей шлюза отдаётся в состоянии: шлюз может прислать тысячи, а состояние идёт каждые полторы секунды
    /// одним кадром канала. Остальные — постранично (<see cref="GetServerNetworksRequest"/>).
    /// </summary>
    public const int MaxStatusNetworks = 256;

    /// <summary>Первые сети шлюза (не больше <see cref="MaxStatusNetworks"/>); сколько их всего — <see cref="TotalNetworks"/>.</summary>
    public IReadOnlyList<string> Networks { get; init; } = [];

    /// <summary>Сколько сетей в сеансе. Служба прежних версий поле не присылает (0) — тогда в списке все сети.</summary>
    public int NetworkCount { get; init; }

    /// <summary>В <see cref="Networks"/> не все сети сеанса.</summary>
    public bool NetworksTruncated { get; init; }

    /// <summary>Число сетей сеанса и для новой службы (счётчик), и для прежней (полный список).</summary>
    [JsonIgnore]
    public int TotalNetworks => Math.Max(NetworkCount, Networks.Count);

    public IReadOnlyList<string> Dns { get; init; } = [];

    public IReadOnlyList<string> DnsSuffixes { get; init; } = [];

    public string? ProxyPac { get; init; }

    /// <summary>В профиле включено «Применять прокси шлюза»: интерфейс ставит PAC в настройки пользователя.</summary>
    public bool ApplyProxy { get; init; }

    /// <summary>Версия libopenconnect помощника — для диагностики.</summary>
    public string? ClientVersion { get; init; }

    public int Mtu { get; init; }

    public bool DtlsActive { get; init; }

    public DateTimeOffset? SessionExpiresUtc { get; init; }
}

/// <summary>Готовая команда установки: интерфейс запускает её с повышением прав и закрывается.</summary>
public sealed record UpdateInstallDto(string FileName, string Arguments, string Version, string LogPath)
{
    public Guid? AttemptId { get; init; }
}

/// <summary>Обновление программы глазами интерфейса: что найдено, что скачано и что можно сделать.</summary>
public sealed record UpdateStatusDto
{
    public string CurrentVersion { get; init; } = "";

    public UpdatePhase Phase { get; init; }

    public string? AvailableVersion { get; init; }

    public DateTimeOffset? ReleasedUtc { get; init; }

    public string? Notes { get; init; }

    public string? NotesUrl { get; init; }

    public long PackageSize { get; init; }

    public long DownloadedBytes { get; init; }

    public DateTimeOffset? LastCheckUtc { get; init; }

    public DateTimeOffset? NextCheckUtc { get; init; }

    public string? LastResult { get; init; }

    public string? SkippedVersion { get; init; }

    /// <summary>Подробный журнал msiexec последней попытки: открывается кнопкой в «О программе».</summary>
    public string? InstallLogPath { get; init; }

    public string? LastInstallResult { get; init; }
}

public sealed record ProfileTestDto(bool Success, string Text);

public sealed record ServiceEvent(long Id, DateTimeOffset TimeUtc, string Level, string Text);

/// <param name="IsOverlay">Адаптер виртуальной сети (Radmin VPN и подобные), распознанный по описанию.</param>
/// <param name="IsTrusted">Защита пропускает трафик адаптера: он доверенный или распознан и доверие к таким включено.</param>
public sealed record AdapterDto(Guid InterfaceGuid, string Name, string Description, string Type, bool IsUp, bool IsHardware, string? Gateway, bool IsPrimary,
    bool IsOverlay = false, bool IsTrusted = false);

public sealed record AddressCheckDto(
    string Query,
    IReadOnlyList<AddressCheckItem> Items,
    string? Note);

public sealed record AddressCheckItem(
    string Address,
    string Decision,
    string Source,
    string TargetName,
    string ExpectedInterface,
    string? ActualInterface,
    bool Blocked,
    string Explanation);
