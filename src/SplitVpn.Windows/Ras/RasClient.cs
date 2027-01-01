using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using SplitVpn.Core.Diagnostics;
using SplitVpn.Core.Settings;
using SplitVpn.Windows.Native;
using SplitVpn.Windows.Net;
using Windows.Win32;
using Windows.Win32.NetworkManagement.Rras;
using static SplitVpn.Windows.Ras.RasConstants;

namespace SplitVpn.Windows.Ras;

public readonly record struct RasConnectionHandle(nint Value)
{
    internal HRASCONN Native => new(Value);

    internal static unsafe RasConnectionHandle From(HRASCONN handle) => new((nint)handle.Value);
}

/// <param name="DeviceType">Тип устройства соединения: "vpn", "PPPoE", "modem" и т. п. (RASDT_*).</param>
public sealed record RasActiveConnection(RasConnectionHandle Handle, string EntryName, string Phonebook, Guid EntryGuid, string DeviceType = "")
{
    /// <summary>PPPoE-подключение к провайдеру: выход в интернет, а не VPN.</summary>
    public bool IsPppoe => string.Equals(DeviceType, RasConstants.DeviceTypePppoe, StringComparison.OrdinalIgnoreCase);
}

/// <param name="ServerEndpoint">Внешний адрес сервера, с которым установлено соединение; null - RAS его не сообщил.</param>
public sealed record RasProjection(uint ClientAddress, uint ServerAddress, uint? ServerEndpoint = null);

public enum RasConnectionStatus
{
    Connecting,
    Connected,
    Disconnected,
    Gone,
}

public sealed record RasDialResult(bool Success, RasConnectionHandle? Handle, uint ErrorCode, string? ErrorText)
{
    /// <summary>Только при истечении нашего срока ожидания. Содержит номера состояний RAS и время, без данных входа.</summary>
    public string? TimeoutTrace { get; init; }

    public string FailureDetail => ErrorCode == 0 || TimeoutTrace is not null
        ? ErrorText ?? "Причина неизвестна"
        : $"{ErrorText} (код {ErrorCode})";
}

public sealed record RasStatistics(ulong BytesSent, ulong BytesReceived, TimeSpan Duration);

/// <summary>Дозвон, отключение и наблюдение за SSTP-соединениями своей телефонной книги.</summary>
public static class RasClient
{
    private const uint RasCsConnected = 0x2000;
    private const uint RasCsDisconnected = 0x2001;

    /// <summary>RASTUNNELENDPOINT_IPv4: в описании конца туннеля записан адрес IPv4.</summary>
    private const uint RasTunnelEndpointIpv4 = 1;

    private static readonly ConcurrentDictionary<nuint, DialOperation> Operations = new();
    private static long _nextOperationId;

    /// <summary>
    /// Асинхронный дозвон. Пароль копируется в RASDIALPARAMS и затирается сразу после вызова RasDial.
    /// При таймауте или отмене соединение разрывается.
    /// </summary>
    public static async Task<RasDialResult> DialAsync(
        string phonebookPath,
        string entryName,
        string userName,
        ReadOnlyMemory<char> password,
        string? domain,
        TimeSpan timeout,
        CancellationToken cancellationToken,
        byte[]? eapIdentity = null,
        bool machineAuthentication = false,
        VpnProtocol protocol = VpnProtocol.Sstp)
    {
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        if (Verbose.IsOn)
        {
            Verbose.Write("Ras", $"дозвон «{entryName}» ({phonebookPath}): пользователь {(string.IsNullOrEmpty(domain) ? "" : domain + "\\")}{userName}, EAP {(eapIdentity is null ? "нет" : "да")}, сертификат компьютера {(machineAuthentication ? "да" : "нет")}, предел {(int)timeout.TotalSeconds} с");
        }

        var result = await DialCoreAsync(phonebookPath, entryName, userName, password, domain, timeout, eapIdentity, machineAuthentication, protocol, cancellationToken);
        if (Verbose.IsOn)
        {
            Verbose.Write("Ras", $"дозвон «{entryName}»: {(result.Success ? "подключено" : $"ошибка {result.ErrorCode} {result.ErrorText}")} за {(int)System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds} мс");
        }

        return result;
    }

    private static async Task<RasDialResult> DialCoreAsync(
        string phonebookPath,
        string entryName,
        string userName,
        ReadOnlyMemory<char> password,
        string? domain,
        TimeSpan timeout,
        byte[]? eapIdentity,
        bool machineAuthentication,
        VpnProtocol protocol,
        CancellationToken cancellationToken)
    {
        // Несостоявшийся дозвон держит запись занятой ещё после RasHangUp: новый RasDial вернул бы 756.
        cancellationToken.ThrowIfCancellationRequested();
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var progress = new RasDialProgress(protocol, timeout);
        await HangUpLeftoversAsync(phonebookPath, entryName);
        cancellationToken.ThrowIfCancellationRequested();
        if (timeout != Timeout.InfiniteTimeSpan)
        {
            timeout -= System.Diagnostics.Stopwatch.GetElapsedTime(started);
            if (timeout <= TimeSpan.Zero)
            {
                return progress.TimedOut(cleaningUp: true);
            }
        }

        var operationId = (nuint)Interlocked.Increment(ref _nextOperationId);
        var operation = new DialOperation(progress);
        Operations[operationId] = operation;
        var pinnedEap = GCHandle.Alloc(eapIdentity ?? [], GCHandleType.Pinned);
        try
        {
            var start = StartDial(phonebookPath, entryName, userName, password.Span, domain, operationId,
                pinnedEap.AddrOfPinnedObject(), (uint)(eapIdentity?.Length ?? 0), machineAuthentication, out var handle);
            operation.Handle = handle;
            if (start != ErrorSuccess)
            {
                await HangUpQuietlyAsync(RasConnectionHandle.From(handle));
                return Failed(start);
            }

            return await WaitAsync(operation, handle, timeout, cancellationToken);
        }
        finally
        {
            Operations.TryRemove(operationId, out _);
            pinnedEap.Free();
        }
    }

    private static async Task HangUpLeftoversAsync(string phonebookPath, string entryName)
    {
        var leftovers = EnumerateConnections().Where(c =>
            string.Equals(c.EntryName, entryName, StringComparison.OrdinalIgnoreCase)
            && SamePhonebook(c.Phonebook, phonebookPath));
        foreach (var leftover in leftovers)
        {
            // Не удалось убрать чужой остаток — дозвон всё равно пробуется: RasDial ответит своим кодом (756).
            await HangUpQuietlyAsync(leftover.Handle);
        }
    }

    /// <summary>
    /// Одна ли это телефонная книга. У соединения без записи в книге (встроенный профиль Windows, rasdial
    /// по имени) путь пуст, а Path.GetFullPath на пустом пути бросает исключение и обрывает обход соединений.
    /// </summary>
    public static bool SamePhonebook(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
        {
            return false;
        }

        try
        {
            return string.Equals(Path.GetFullPath(left), Path.GetFullPath(right), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            // Путь с недопустимыми знаками: сравниваем как есть, чтобы обход соединений не прерывался.
            return string.Equals(left, right, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>Разрывает соединение и ждёт, пока RAS освободит дескриптор (требование RasHangUp).</summary>
    public static async Task HangUpAsync(RasConnectionHandle handle, CancellationToken cancellationToken)
    {
        if (handle.Value == 0)
        {
            return;
        }

        var code = PInvoke.RasHangUp(handle.Native);
        if (Verbose.IsOn)
        {
            Verbose.Write("Ras", $"разрыв соединения {handle.Value}: код {code}");
        }
        if (!AlreadyGone(code))
        {
            throw new NativeCallException("RasHangUp", code);
        }

        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        while (GetStatus(handle).Status != RasConnectionStatus.Gone)
        {
            if (System.Diagnostics.Stopwatch.GetElapsedTime(started) >= TimeSpan.FromSeconds(15))
            {
                // RAS не отпустил соединение: успехом это не считается, иначе служба забыла бы живой туннель.
                throw new NativeCallException("RasHangUp", ErrorTimeout);
            }

            await Task.Delay(50, cancellationToken);
        }
    }

    /// <summary>
    /// Разрывать уже разорванное соединение — не ошибка. Неудачный дозвон оставляет соединение в этом
    /// состоянии, и RasHangUp отвечает «подключение разорвано» (668) или «порт не открыт» (618): считать
    /// это сбоем нельзя, иначе уборка после дозвона подменила бы собой настоящую причину отказа.
    /// <para>Служба RasMan остановлена или не запускается (<see cref="RasUnavailable"/>): её соединений больше нет, как и в
    /// <see cref="GetStatus"/>. Ошибка здесь оставляла бы туннель «живым» для службы, хотя разрывать уже нечего.</para>
    /// </summary>
    internal static bool AlreadyGone(uint code) => code is ErrorSuccess or ErrorInvalidHandle
        or ErrorNoConnection or ErrorPortNotOpen or ErrorPortDisconnected or ErrorAlreadyDisconnecting
        || RasUnavailable(code);

    /// <summary>
    /// Уборка за неудавшимся дозвоном: сбой самого разрыва не должен заменить собой ошибку подключения,
    /// ради которой этот разрыв и делается, — иначе пользователь видит «RasHangUp», а не настоящую причину.
    /// </summary>
    private static async Task HangUpQuietlyAsync(RasConnectionHandle handle)
    {
        try
        {
            await HangUpAsync(handle, CancellationToken.None);
        }
        catch (NativeCallException)
        {
            // Соединение осталось за RAS: следующий дозвон уберёт его как остаток (HangUpLeftoversAsync).
        }
    }

    public static unsafe (RasConnectionStatus Status, uint Error) GetStatus(RasConnectionHandle handle)
    {
        var status = new RASCONNSTATUSW { dwSize = (uint)sizeof(RASCONNSTATUSW) };
        var code = PInvoke.RasGetConnectStatus(handle.Native, ref status);
        if (code == ErrorInvalidHandle)
        {
            return (RasConnectionStatus.Gone, 0);
        }

        if (RasUnavailable(code))
        {
            // Служба удалённого доступа остановлена или не запускается: её соединений больше нет. Ошибка здесь на каждом
            // тике оставляла бы туннель навсегда «поднятым», без нового дозвона (как и при перечислении соединений).
            return (RasConnectionStatus.Gone, code);
        }

        NativeCallException.ThrowIfFailed(code, "RasGetConnectStatus");
        var state = (uint)status.rasconnstate;
        return state switch
        {
            RasCsConnected => (RasConnectionStatus.Connected, 0),
            RasCsDisconnected => (RasConnectionStatus.Disconnected, status.dwError),
            _ => (RasConnectionStatus.Connecting, status.dwError),
        };
    }

    /// <summary>
    /// Коды, которыми RAS сообщает, что его служба не работает и не может быть запущена: ERROR_RASMAN_CANNOT_INITIALIZE,
    /// ERROR_SERVICE_DISABLED, ERROR_SERVICE_NOT_ACTIVE, ERROR_SERVICE_DEPENDENCY_FAIL.
    /// </summary>
    public static bool RasUnavailable(uint code) => code is 711 or 1058 or 1062 or 1068;

    /// <summary>
    /// Коды, которыми вызов RAS обрывается, пока служба RasMan перезапускается: RPC_S_SERVER_UNAVAILABLE,
    /// RPC_S_CALL_FAILED, RPC_S_CALL_FAILED_DNE. Как и <see cref="RasUnavailable"/>, они проходят сами.
    /// </summary>
    public static bool RpcUnavailable(uint code) => code is 1722 or 1726 or 1727;

    /// <summary>Активные соединения; для подхвата фильтруются по пути телефонной книги.</summary>
    public static unsafe IReadOnlyList<RasActiveConnection> EnumerateConnections()
    {
        var count = 4;
        for (var attempt = 1; ; attempt++)
        {
            var buffer = new RASCONNW[count];
            buffer[0].dwSize = (uint)sizeof(RASCONNW);
            var size = (uint)(sizeof(RASCONNW) * count);
            var code = PInvoke.RasEnumConnections(buffer, ref size, out var returned);
            if (code == ErrorBufferTooSmall && attempt < MaxBufferAttempts)
            {
                count = GrowCapacity(count, size, sizeof(RASCONNW));
                continue;
            }

            if (RasUnavailable(code))
            {
                // Служба удалённого доступа не запускается (отключена, сломана её зависимость): RAS-подключений нет
                // и быть не может. Ошибка здесь останавливала бы отключение, сверку и «Восстановить сеть»,
                // в том числе у тех, кто пользуется только AnyConnect.
                return [];
            }

            NativeCallException.ThrowIfFailed(code, "RasEnumConnections");
            return buffer.Take((int)Math.Min(returned, (uint)buffer.Length)).Select(c => new RasActiveConnection(
                RasConnectionHandle.From(c.hrasconn),
                c.szEntryName.AsReadOnlySpan().SliceAtNull().ToString(),
                c.szPhonebook.AsReadOnlySpan().SliceAtNull().ToString(),
                c.guidEntry,
                c.szDeviceType.AsReadOnlySpan().SliceAtNull().ToString())).ToList();
        }
    }

    public static unsafe RasProjection GetProjection(RasConnectionHandle handle)
    {
        var info = new RAS_PROJECTION_INFO { version = (RASAPIVERSION)RasApiVersionCurrent };
        var size = (uint)sizeof(RAS_PROJECTION_INFO);
        var code = PInvoke.RasGetProjectionInfoEx(handle.Native, ref info, ref size);
        if (code == ErrorBufferTooSmall)
        {
            using var arena = new NativeArena();
            var buffer = (RAS_PROJECTION_INFO*)arena.Alloc<byte>(checked((int)size));
            buffer->version = (RASAPIVERSION)RasApiVersionCurrent;
            code = PInvoke.RasGetProjectionInfoEx(handle.Native, buffer, &size);
            NativeCallException.ThrowIfFailed(code, "RasGetProjectionInfoEx");
            return Projection(*buffer) with { ServerEndpoint = GetServerEndpoint(handle) };
        }
        NativeCallException.ThrowIfFailed(code, "RasGetProjectionInfoEx");
        return Projection(info) with { ServerEndpoint = GetServerEndpoint(handle) };
    }

    /// <summary>
    /// Адрес сервера VPN-соединения (remoteEndPoint). Сведения необязательные: сбой чтения, пустой или IPv6-адрес
    /// означают «неизвестен» и подключению не мешают.
    /// </summary>
    private static unsafe uint? GetServerEndpoint(RasConnectionHandle handle)
    {
        var status = new RASCONNSTATUSW { dwSize = (uint)sizeof(RASCONNSTATUSW) };
        if (PInvoke.RasGetConnectStatus(handle.Native, ref status) != ErrorSuccess || status.remoteEndPoint.dwType != RasTunnelEndpointIpv4)
        {
            return null;
        }

        var address = NetInventory.ToHostOrder(status.remoteEndPoint.Anonymous.ipv4.S_un.S_addr);
        return address == 0 ? null : address;
    }

    internal static RasProjection Projection(RAS_PROJECTION_INFO info)
    {
        if (info.type == RASPROJECTION_INFO_TYPE.PROJECTION_INFO_TYPE_IKEv2)
        {
            return new RasProjection(NetInventory.ToHostOrder(info.ikev2.ipv4Address.S_un.S_addr),
                NetInventory.ToHostOrder(info.ikev2.ipv4ServerAddress.S_un.S_addr));
        }

        return new RasProjection(
            NetInventory.ToHostOrder(info.ppp.ipv4Address.S_un.S_addr),
            NetInventory.ToHostOrder(info.ppp.ipv4ServerAddress.S_un.S_addr));
    }

    public static unsafe RasStatistics GetStatistics(RasConnectionHandle handle)
    {
        var stats = new RAS_STATS { dwSize = (uint)sizeof(RAS_STATS) };
        var code = PInvoke.RasGetConnectionStatistics(handle.Native, ref stats);
        NativeCallException.ThrowIfFailed(code, "RasGetConnectionStatistics");
        return new RasStatistics(stats.dwBytesXmited, stats.dwBytesRcved, TimeSpan.FromMilliseconds(stats.dwConnectDuration));
    }

    /// <summary>Текст кода ошибки: коды RAS спрашиваются у RAS, остальные (в том числе CryptoAPI) — у системы.</summary>
    public static string ErrorText(uint code) => NativeCallException.Describe(code);

    private static unsafe uint StartDial(
        string phonebookPath,
        string entryName,
        string userName,
        ReadOnlySpan<char> password,
        string? domain,
        nuint operationId,
        nint eapData,
        uint eapSize,
        bool machineAuthentication,
        out HRASCONN handle)
    {
        var parameters = new RASDIALPARAMSW { dwSize = (uint)sizeof(RASDIALPARAMSW), dwCallbackId = operationId };
        try
        {
            CopyTo(entryName, parameters.szEntryName.AsSpan());
            CopyTo(userName, parameters.szUserName.AsSpan());
            CopyTo(password, parameters.szPassword.AsSpan());
            CopyTo(domain ?? "", parameters.szDomain.AsSpan());
            delegate* unmanaged[Stdcall]<nuint, uint, HRASCONN, uint, RASCONNSTATE, uint, uint, uint> callback = &OnDialEvent;
            var extensions = new RASDIALEXTENSIONS
            {
                dwSize = (uint)sizeof(RASDIALEXTENSIONS),
                dwfOptions = PInvoke.RDEOPT_DisableConnectedUI | PInvoke.RDEOPT_DisableReconnectUI | PInvoke.RDEOPT_DisableReconnect
                    | (machineAuthentication ? PInvoke.RDEOPT_NoUser : 0),
                RasEapInfo = new RASEAPINFO { dwSizeofEapInfo = eapSize, pbEapInfo = (byte*)eapData },
            };
            return PInvoke.RasDial(extensions, phonebookPath, parameters, NotifierTypeRasDialFunc2, (void*)callback, out handle);
        }
        finally
        {
            parameters.szPassword.AsSpan().Clear();
        }
    }

    private static async Task<RasDialResult> WaitAsync(DialOperation operation, HRASCONN handle, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var connection = RasConnectionHandle.From(handle);
        try
        {
            var error = await operation.Completion.Task.WaitAsync(timeout, cancellationToken);
            if (error == ErrorSuccess)
            {
                return new RasDialResult(true, connection, 0, null);
            }

            await HangUpQuietlyAsync(connection);
            return Failed(error);
        }
        catch (TimeoutException)
        {
            // RasHangUp сам вызовет Disconnected. Снимаем состояние до разрыва.
            var failure = operation.Progress.TimedOut();
            await HangUpQuietlyAsync(connection);
            return failure;
        }
        catch (OperationCanceledException)
        {
            await HangUpQuietlyAsync(connection);
            throw;
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static uint OnDialEvent(nuint callbackId, uint subEntry, HRASCONN handle, uint message, RASCONNSTATE state, uint error, uint extendedError)
    {
        if (!Operations.TryGetValue(callbackId, out var operation))
        {
            return 0;
        }

        operation.Progress.Observe(state);
        // Неуправляемый обратный вызов: Verbose.Write не бросает исключений и не держит блокировок.
        if (Verbose.IsOn)
        {
            Verbose.Write("Ras", $"дозвон {callbackId}: состояние {(uint)state}, ошибка {error}/{extendedError}");
        }

        if (error != ErrorSuccess)
        {
            operation.Completion.TrySetResult(error);
            return 0;
        }

        switch ((uint)state)
        {
            case RasCsConnected:
                operation.Completion.TrySetResult(ErrorSuccess);
                return 0;
            case RasCsDisconnected:
                // Разрыв без кода — сервер закрыл соединение: код 628 RAS вместо «Неверная функция» (1).
                operation.Completion.TrySetResult(extendedError != 0 ? extendedError : ErrorDisconnection);
                return 0;
            default:
                return 1;
        }
    }

    /// <summary>
    /// Сколько раз перечисление RAS (RasEnumConnections, RasEnumEntries) повторяется с бо́льшим буфером: соединения и
    /// записи могут прибавляться между вызовами, но бесконечный круг на ERROR_BUFFER_TOO_SMALL держал бы очередь службы.
    /// </summary>
    internal const int MaxBufferAttempts = 8;

    /// <summary>
    /// Новая ёмкость буфера перечисления после ERROR_BUFFER_TOO_SMALL: требуемые байты в элементах с запасом в один
    /// элемент и не меньше прежней ёмкости плюс один — иначе ответ с прежним или меньшим размером зациклил бы повторы.
    /// </summary>
    internal static int GrowCapacity(int current, uint requiredBytes, int elementSize)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(elementSize);
        var required = requiredBytes / (ulong)elementSize + 1;
        return (int)Math.Min(Math.Max((ulong)current + 1, required), int.MaxValue / (ulong)elementSize);
    }

    private static void CopyTo(ReadOnlySpan<char> value, Span<char> target)
    {
        if (value.Length >= target.Length)
        {
            throw new ArgumentException("Значение не помещается в поле RAS.");
        }

        target.Clear();
        value.CopyTo(target);
    }

    private static RasDialResult Failed(uint code) => new(false, null, code, ErrorText(code));

    private sealed class DialOperation(RasDialProgress progress)
    {
        public RasDialProgress Progress { get; } = progress;

        public TaskCompletionSource<uint> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public HRASCONN Handle { get; set; }
    }
}
