using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SplitVpn.Core.SshTunnel;
using SplitVpn.Windows.Net;
using SplitVpn.Windows.Operations;
using Windows.Win32;

namespace SplitVpn.Windows.SshTunnel;

/// <summary>
/// Запускает движок «VPN поверх SSH» (sing-box.exe из каталога службы). Настройки с закрытым ключом уходят
/// процессу через стандартный ввод: на диске, в командной строке и в окружении ключа нет. Процесс помещается
/// в Job с KILL_ON_JOB_CLOSE до передачи настроек: если служба упала, движок её не переживёт, а с ним исчезнет
/// и адаптер туннеля.
/// </summary>
public sealed partial class SystemSshTunnelOps : ISshTunnelOps, IDisposable
{
    public const string EngineFileName = "sing-box.exe";

    /// <summary>Сколько ждать появления адаптера после запуска движка.</summary>
    internal static readonly TimeSpan AdapterDeadline = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan AdapterPoll = TimeSpan.FromMilliseconds(250);

    private readonly Dictionary<string, Task<string>> _nativePreparations = new(StringComparer.OrdinalIgnoreCase);
    private readonly string _enginePath;
    private readonly string _workDirectory;
    private readonly SafeFileHandle _job;
    private readonly Action<string>? _diagnostics;

    /// <param name="enginePath">Полный путь к sing-box.exe.</param>
    /// <param name="workDirectory">Рабочий каталог движка: пустая папка, куда он не должен ничего писать.</param>
    /// <param name="diagnostics">Куда писать пояснения к непрошедшей проверке связи (журнал службы).</param>
    public SystemSshTunnelOps(string enginePath, string workDirectory, Action<string>? diagnostics = null)
    {
        _diagnostics = diagnostics;
        _enginePath = Path.GetFullPath(enginePath);
        _workDirectory = workDirectory;
        _job = ChildProcessJob.CreateKillOnClose("движка «VPN поверх SSH»");
    }

    public string? EnginePath => File.Exists(_enginePath) ? _enginePath : null;

    /// <summary>
    /// Аргументы движка: настройки из стандартного ввода. Секретов и адреса сервера здесь нет - командную
    /// строку процесса видит любой пользователь компьютера.
    /// </summary>
    internal static IReadOnlyList<string> Arguments(string workDirectory) => ["run", "-c", "stdin", "-D", workDirectory, "--disable-color"];

    public ISshTunnelSession Start(SingBoxParameters parameters, ReadOnlySpan<char> privateKey, Action<SshTunnelEvent> onEvent)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ArgumentNullException.ThrowIfNull(onEvent);
        if (!File.Exists(_enginePath))
        {
            throw new FileNotFoundException("Не найден движок «VPN поверх SSH»: переустановите программу.", _enginePath);
        }

        lock (_nativePreparations)
        {
            var profileAlias = parameters.InterfaceName.EndsWith("-2", StringComparison.Ordinal)
                ? parameters.InterfaceName[..^2] : parameters.InterfaceName;
            if (_nativePreparations.TryGetValue(profileAlias, out var pending) && !pending.IsCompleted)
            {
                throw new IOException("Windows ещё подготавливает адаптер SSH.");
            }
        }
        EnsureAliasAvailable(parameters.InterfaceName);

        Directory.CreateDirectory(_workDirectory);

        var config = new byte[SingBoxConfig.BufferSize(privateKey.Length)];
        Process? process = null;
        try
        {
            var length = SingBoxConfig.Write(config, parameters, privateKey);
            var start = new ProcessStartInfo(_enginePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
                WorkingDirectory = _workDirectory,
            };
            foreach (var argument in Arguments(_workDirectory))
            {
                start.ArgumentList.Add(argument);
            }

            // Общая с помощниками AnyConnect очередь запусков: их наследуемые концы труб не должны достаться движку.
            lock (ChildProcessJob.StartGate)
            {
                process = Process.Start(start) ?? throw new InvalidOperationException("Движок «VPN поверх SSH» не запустился.");
            }

            // До передачи настроек: без Job движок пережил бы падение службы и продолжал держать туннель без присмотра.
            if (!PInvoke.AssignProcessToJobObject(_job, process.SafeHandle))
            {
                throw new Win32Exception(Marshal.GetLastPInvokeError(), "Не удалось взять движок «VPN поверх SSH» под надзор службы");
            }

            var session = new Session(process, parameters, onEvent, config, length);
            config = [];
            return session;
        }
        catch
        {
            if (process is not null)
            {
                ChildProcessJob.KillQuietly(process);
                process.Dispose();
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(config);
        }
    }

    public Task<string> PrepareInterfaceAsync(string name) => PrepareInterfaceAsync(name, AdapterDeadline, PrepareProfileAsync);

    internal async Task<string> PrepareInterfaceAsync(string name, TimeSpan timeout, Func<string, CancellationToken, Task<string>> prepare)
    {
        Task<string> preparation;
        lock (_nativePreparations)
        {
            if (!_nativePreparations.TryGetValue(name, out preparation!))
            {
                preparation = Task.Run(async () =>
                {
                    using var limit = new CancellationTokenSource(timeout);
                    try { return await prepare(name, limit.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (limit.IsCancellationRequested)
                    {
                        throw new IOException($"Windows не освободила адаптер {name} за отведённое время.");
                    }
                });
                _nativePreparations.Add(name, preparation);
                _ = preparation.ContinueWith(completed =>
                {
                    _ = completed.Exception;
                    lock (_nativePreparations) { _nativePreparations.Remove(name); }
                }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }

        try { return await preparation.WaitAsync(timeout).ConfigureAwait(false); }
        catch (TimeoutException ex)
        {
            throw new IOException($"Windows не освободила адаптер {name} за отведённое время.", ex);
        }
    }

    private async Task<string> PrepareProfileAsync(string name, CancellationToken token)
    {
        var selected = await SelectAliasAsync(name, candidate => PrepareAliasAsync(candidate, WindowsAliases, _diagnostics, token),
            WindowsAliases.DevicePresent).ConfigureAwait(false);
        if (selected != name)
            _diagnostics?.Invoke($"Для повторного подключения SSH выбрано свободное имя {selected}.");
        return selected;
    }

    internal enum AliasState { Free, RemovedDevice, Occupied }

    internal static async Task<string> SelectAliasAsync(string name, Func<string, Task<AliasState>> prepare, Func<string, bool> present)
    {
        var primary = await prepare(name).ConfigureAwait(false);
        if (primary == AliasState.Occupied)
            throw new IOException($"Имя сетевого адаптера SSH {name} уже занято.");

        // У обоих адаптеров один IPv4. Дожидаемся удаления устройства предыдущего сеанса
        // и при возврате с резервного имени на основное.
        var spare = name + "-2";
        var secondary = await prepare(spare).ConfigureAwait(false);
        // Пока готовилось второе имя, могло вернуться устройство первого.
        foreach (var alias in new[] { name, spare })
        {
            if (present($@"SWD\Wintun\{SingTunInterfaceGuid(alias):B}"))
                throw new IOException($"Устройство адаптера SSH {alias} снова присутствует в Windows.");
        }

        if (primary == AliasState.Free) return name;
        if (secondary == AliasState.Free) return spare;
        throw new IOException($"Windows ещё удерживает имена адаптеров SSH {name} и {spare}.");
    }

    // sing-tun формирует идентификатор устройства из MD5("wintun" + имя).
    // Алгоритм нужен для совместимости с форматом идентификатора движка.
#pragma warning disable CA5351
    internal static Guid SingTunInterfaceGuid(string name) => new(MD5.HashData(Encoding.UTF8.GetBytes("wintun" + name)));
#pragma warning restore CA5351

    internal static bool IsRetainedSibling(string name, Guid? actual, Func<string, bool> present)
    {
        var sibling = name.EndsWith("-2", StringComparison.Ordinal) ? name[..^2] : name + "-2";
        var guid = SingTunInterfaceGuid(sibling);
        return actual == guid && !present($@"SWD\Wintun\{guid:B}");
    }

    /// <summary>
    /// Чьё имя осталось после уборки. Прежний LUID без читаемого GUID — своё имя, которое Windows ещё не отпустила;
    /// другой LUID без GUID или чужой GUID — имя занято.
    /// </summary>
    internal static AliasState RetainedAliasState(string name, ulong? originalLuid, ulong remaining, Guid? owner, Func<string, bool> present) =>
        owner == SingTunInterfaceGuid(name)
        || (owner is null && remaining == originalLuid)
        || IsRetainedSibling(name, owner, present)
            ? AliasState.RemovedDevice
            : AliasState.Occupied;

    /// <summary>Обращения к Windows при подготовке имени адаптера; в тестах подменяются.</summary>
    internal sealed record AliasSystem(
        Func<string, ulong?> FindLuid,
        Func<ulong, Guid?> InterfaceGuid,
        Func<string, bool> DevicePresent,
        Func<string, (uint Result, uint Node)> LocatePhantom,
        Func<uint, uint> UninstallDevice,
        Action<string, Guid, CancellationToken> RemoveStaleEntries,
        Action<string> OpenForCleanup);

    private static readonly AliasSystem WindowsAliases = new(
        TunnelInterfaceConfig.FindLuid,
        TunnelInterfaceConfig.InterfaceGuid,
        TunnelInterfaceConfig.DevicePresent,
        TunnelInterfaceConfig.LocatePhantom,
        TunnelInterfaceConfig.UninstallDevice,
        (name, guid, token) => TunnelInterfaceConfig.RemoveStaleWintunEntries(name, guid, token),
        OpenForCleanup);

    internal static async Task<AliasState> PrepareAliasAsync(string name, AliasSystem system, Action<string>? diagnostics, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var elapsed = Stopwatch.StartNew();
        var guid = SingTunInterfaceGuid(name);
        var instance = $@"SWD\Wintun\{guid:B}";
        var originalLuid = system.FindLuid(name);
        if (originalLuid is { } luid)
        {
            var actual = system.InterfaceGuid(luid);
            if (actual != guid)
            {
                if (system.DevicePresent(instance))
                    throw new IOException($"Прежнее устройство SSH {name} ещё присутствует в Windows.");
                // NSI может связать основное имя с исчезнувшим резервным устройством.
                if (!IsRetainedSibling(name, actual, system.DevicePresent))
                    return AliasState.Occupied;
            }
            else if (system.DevicePresent(instance))
            {
                diagnostics?.Invoke($"Ожидание освобождения адаптера SSH {name}, устройство {instance}, LUID {luid}.");
                cancellationToken.ThrowIfCancellationRequested();
                system.OpenForCleanup(name);
                while (elapsed.Elapsed < AdapterDeadline - TimeSpan.FromSeconds(5) && system.DevicePresent(instance))
                    await Task.Delay(AdapterPoll, cancellationToken).ConfigureAwait(false);
            }
        }

        if (system.DevicePresent(instance))
            throw new IOException($"Windows ещё не удалила устройство адаптера SSH {name}.");
        cancellationToken.ThrowIfCancellationRequested();
        TunnelInterfaceConfig.RemovePhantomWintun(guid, system.LocatePhantom, system.DevicePresent, system.UninstallDevice, diagnostics, cancellationToken);
        try
        {
            system.RemoveStaleEntries(name, guid, cancellationToken);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
        {
            // Как и отказ в удалении устройства: годность имени решает проверка ниже.
            diagnostics?.Invoke($"Не удалось удалить запись реестра адаптера SSH {name} ({ex.Message}), подготовка адаптера продолжается.");
        }

        cancellationToken.ThrowIfCancellationRequested();
        var left = system.FindLuid(name);
        // Устройство могло вернуться во время уборки: у обоих имён один IPv4, и второй адаптер рядом с живым недопустим.
        if (system.DevicePresent(instance))
            throw new IOException($"Устройство адаптера SSH {name} снова присутствует в Windows.");
        if (left is not { } remaining) return AliasState.Free;
        if (RetainedAliasState(name, originalLuid, remaining, system.InterfaceGuid(remaining), system.DevicePresent) == AliasState.Occupied)
            return AliasState.Occupied;
        diagnostics?.Invoke($"Устройство SSH {name} отсутствует, Windows ещё удерживает его имя.");
        return AliasState.RemovedDevice;
    }

    private static void OpenForCleanup(string name)
    {
        try
        {
            var adapter = WintunOpenAdapter(name);
            if (adapter != 0) { WintunCloseAdapter(adapter); }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            throw new IOException("Не удалось загрузить библиотеку Wintun для очистки адаптера SSH.", ex);
        }
    }

    [LibraryImport("wintun.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.ApplicationDirectory)]
    private static partial nint WintunOpenAdapter(string name);

    [LibraryImport("wintun.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.ApplicationDirectory)]
    private static partial void WintunCloseAdapter(nint adapter);

    internal static void EnsureAliasAvailable(string name)
    {
        if (TunnelInterfaceConfig.FindLuid(name) is not null)
        {
            throw new IOException($"Имя сетевого адаптера SSH {name} уже занято.");
        }
    }

    public async Task<bool> CanReadKeyAsync(SingBoxParameters parameters, string privateKey, CancellationToken cancellationToken)
    {
        var config = new byte[SingBoxConfig.BufferSize(privateKey.Length)];
        try
        {
            var length = SingBoxConfig.Write(config, parameters, privateKey);
            var start = new ProcessStartInfo(_enginePath)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                ArgumentList = { "check", "-c", "stdin", "--disable-color" },
            };
            Process process;
            lock (ChildProcessJob.StartGate)
            {
                process = Process.Start(start) ?? throw new IOException("Не удалось проверить ключ SSH.");
            }

            using (process)
            {
                try
                {
                    if (!PInvoke.AssignProcessToJobObject(_job, process.SafeHandle))
                    {
                        throw new Win32Exception(Marshal.GetLastPInvokeError());
                    }

                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    deadline.CancelAfter(AdapterDeadline);
                    using var stop = deadline.Token.Register(() => ChildProcessJob.KillQuietly(process));
                    var output = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
                    var error = process.StandardError.BaseStream.CopyToAsync(Stream.Null, deadline.Token);
                    await process.StandardInput.BaseStream.WriteAsync(config.AsMemory(0, length), deadline.Token).ConfigureAwait(false);
                    process.StandardInput.Close();
                    await Task.WhenAll(output, error, process.WaitForExitAsync(deadline.Token)).ConfigureAwait(false);
                    return process.ExitCode == 0;
                }
                finally
                {
                    ChildProcessJob.KillQuietly(process);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(config);
        }
    }

    public (ulong Sent, ulong Received)? GetCounters(ulong luid)
    {
        var row = new global::Windows.Win32.NetworkManagement.IpHelper.MIB_IF_ROW2 { InterfaceLuid = new() { Value = luid } };
        return PInvoke.GetIfEntry2(ref row) == 0 ? (row.OutOctets, row.InOctets) : null;
    }

    public int StopLeftovers() => StopOwn(_enginePath);

    /// <summary>Срок одной проверки связи: новое соединение через туннель и ответ сервера DNS.</summary>
    internal static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Имя для проверочного запроса: зарезервированный учебный домен, он есть у любого сервера DNS и ни о чём не сообщает.</summary>
    private const string ProbeName = "example.com";

    public async Task<bool> ProbeAsync(Dns.DnsRoute route, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(route);
        if (route.InterfaceIndex is not > 0) return false;
        var query = Core.Dns.DnsMessage.BuildQuery((ushort)Random.Shared.Next(1, 65536), ProbeName, Core.Dns.DnsMessage.TypeA);
        // Пересылка сверяет идентификатор и вопрос. Любой совпавший ответ, включая SERVFAIL, доказывает,
        // что данные прошли через туннель туда и обратно.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(ProbeTimeout);
        var probes = route.Servers.Select(server => Dns.DnsForwarder.ForwardAsync(query, [server], route.InterfaceIndex,
            ProbeTimeout, route.TcpOnly, limit.Token, acceptServerFailure: true, retryTcpOnSilence: route.RetryTcpOnSilence)).ToList();
        try
        {
            while (probes.Count > 0)
            {
                var finished = await Task.WhenAny(probes).ConfigureAwait(false);
                probes.Remove(finished);
                if (await finished.ConfigureAwait(false) is not null) { return true; }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Истёк общий срок проверки.
        }
        finally
        {
            await limit.CancelAsync().ConfigureAwait(false);
            try { await Task.WhenAll(probes).ConfigureAwait(false); }
            catch (OperationCanceledException) when (limit.IsCancellationRequested) { }
        }

        cancellationToken.ThrowIfCancellationRequested();
        _diagnostics?.Invoke($"Проверка связи через туннель с адаптером {route.InterfaceIndex}: нет ответа DNS ({(route.TcpOnly ? "TCP" : "UDP/TCP")}, серверов: {route.Servers.Count}).");
        return false;
    }

    /// <summary>
    /// Завершает процессы движка, запущенные из этого файла: остались от упавшей службы (если Job не сработал)
    /// или мешают восстановлению сети. Чужой sing-box - из другой папки, от другой программы - не трогается.
    /// <paramref name="exceptProcessId"/> — процесс, который не трогается (сама команда восстановления, запущенная из
    /// того же файла, что и служба). <paramref name="include"/> — дополнительный отбор по номеру процесса (например, не
    /// трогать другие команды восстановления из того же файла); null — все процессы файла.
    /// </summary>
    public static int StopOwn(string enginePath, int? exceptProcessId = null, Func<int, bool>? include = null)
    {
        var path = Path.GetFullPath(enginePath);
        var stopped = 0;
        var failures = new List<string>();
        foreach (var candidate in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)))
        {
            using (candidate)
            {
                var owned = false;
                try
                {
                    if (candidate.Id == exceptProcessId
                        || !string.Equals(Native.ProcessImage.TryGetPath(candidate), path, StringComparison.OrdinalIgnoreCase)
                        || (include is not null && !include(candidate.Id)))
                    {
                        continue;
                    }

                    owned = true;
                    candidate.Kill(entireProcessTree: true);
                    if (!candidate.WaitForExit(5000))
                    {
                        throw new TimeoutException($"Процесс {candidate.Id} не завершился за 5 секунд.");
                    }

                    stopped++;
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException or TimeoutException)
                {
                    if (owned)
                    {
                        try { if (candidate.HasExited) { continue; } }
                        catch (Exception statusError) when (statusError is InvalidOperationException or Win32Exception) { }
                        failures.Add(ex.Message);
                    }
                }
            }
        }

        if (failures.Count > 0) { throw new IOException(string.Join("; ", failures)); }
        return stopped;
    }

    /// <summary>
    /// Номера работающих процессов, запущенных из этого файла, кроме <paramref name="exceptProcessId"/> и тех, кого не
    /// пропустил <paramref name="include"/>.
    /// </summary>
    public static IReadOnlyList<int> FindOwn(string imagePath, int? exceptProcessId = null, Func<int, bool>? include = null)
    {
        var path = Path.GetFullPath(imagePath);
        var found = new List<int>();
        foreach (var candidate in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)))
        {
            using (candidate)
            {
                if (candidate.Id != exceptProcessId && string.Equals(Native.ProcessImage.TryGetPath(candidate), path, StringComparison.OrdinalIgnoreCase)
                    && (include is null || include(candidate.Id)))
                {
                    found.Add(candidate.Id);
                }
            }
        }

        return found;
    }

    public void Dispose() => _job.Dispose();

    internal sealed class Session : ISshTunnelSession
    {
        /// <summary>Сколько после выхода движка дочитывается его вывод.</summary>
        internal static readonly TimeSpan OutputDrainTimeout = TimeSpan.FromSeconds(2);

        private readonly Lock _raise = new();
        private bool _ended;

        private readonly Process _process;
        private readonly SingBoxParameters _parameters;
        private readonly Action<SshTunnelEvent> _onEvent;
        private readonly CancellationTokenSource _stop = new();
        private readonly TaskCompletionSource _exited = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposed;

        public Session(Process process, SingBoxParameters parameters, Action<SshTunnelEvent> onEvent, byte[] config, int length, TimeSpan? writeTimeout = null)
        {
            _process = process;
            _parameters = parameters;
            _onEvent = onEvent;
            _ = Task.Run(() => RunAsync(config, length, writeTimeout ?? AdapterDeadline));
        }

        public Task Exited => _exited.Task;

        public bool? HasEstablishedTransport()
        {
            if (_exited.Task.IsCompleted) { return false; }
            try { return SshTcpConnections.HasEstablished(_process.Id, _parameters.Server, _parameters.Port); }
            catch (InvalidOperationException) { return _exited.Task.IsCompleted ? false : null; }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _stop.Cancel();
            }

            // Предыдущая попытка могла не завершить процесс.
            ChildProcessJob.KillQuietly(_process);
        }

        /// <summary>
        /// Читает вывод движка, ждёт адаптер и следит за выходом процесса. Последнее событие всегда
        /// <see cref="SshTunnelExited"/>, ровно одно.
        /// </summary>
        private async Task RunAsync(byte[] config, int length, TimeSpan writeTimeout)
        {
            string? failure = null;
            int? code = null;
            try
            {
                var output = PumpAsync(_process.StandardOutput);
                var errors = PumpAsync(_process.StandardError);
                using (var deadline = new CancellationTokenSource(writeTimeout))
                using (deadline.Token.Register(() => ChildProcessJob.KillQuietly(_process)))
                {
                    try
                    {
                        await _process.StandardInput.BaseStream.WriteAsync(config.AsMemory(0, length)).ConfigureAwait(false);
                        _process.StandardInput.Close();
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(config);
                    }
                }

                var adapter = WaitAdapterAsync();
                await _process.WaitForExitAsync().ConfigureAwait(false);
                await _stop.CancelAsync().ConfigureAwait(false);
                // Выход движка — по выходу процесса, а не по концу его вывода: трубу вывода может держать открытой
                // унаследовавший её процесс, и тогда выход не наступил бы никогда, а новый движок ждал бы адрес
                // прежнего. Остаток вывода дочитывается недолго, затем выход объявляется, не дожидаясь чтения. Оборвать
                // его надёжно нечем: трубы открыты синхронными дескрипторами, Process.Dispose потоки вывода не закрывает,
                // а закрытие дескриптора посреди синхронного чтения висящее чтение надёжно не прерывает. Пока трубу держит унаследовавший её процесс, задача чтения занимает поток
                // пула и завершается с его выходом; строки, пришедшие после выхода движка, отбрасывает Raise.
                var drained = Task.WhenAll(output, errors);
                await Task.WhenAny(drained, Task.Delay(OutputDrainTimeout)).ConfigureAwait(false);
                failure = await adapter.ConfigureAwait(false);
                code = _process.ExitCode;
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or IOException or ObjectDisposedException)
            {
                ChildProcessJob.KillQuietly(_process);
                await _process.WaitForExitAsync().ConfigureAwait(false);
                failure = ex.Message;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(config);
                Raise(new SshTunnelExited(code, failure));
                _process.Dispose();
                _exited.TrySetResult();
            }
        }

        private async Task PumpAsync(StreamReader reader)
        {
            try
            {
                while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
                {
                    if (line.Length > 0)
                    {
                        Raise(new SshTunnelLog(line));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
            {
                // Процесс завершён, поток закрыт (в том числе посреди чтения).
            }
        }

        /// <summary>Ждёт адаптер движка, задаёт ему адрес /32, MTU и метрику. Возвращает причину неудачи или null.</summary>
        private async Task<string?> WaitAdapterAsync()
        {
            var deadline = Stopwatch.StartNew();
            Win32Exception? last = null;
            try
            {
                while (deadline.Elapsed < AdapterDeadline)
                {
                    if (TunnelInterfaceConfig.FindLuid(_parameters.InterfaceName) is { } luid && TunnelInterfaceConfig.IsPresentWintun(luid))
                    {
                        try
                        {
                            // Движок назначает адрес сам; служба приводит его к /32, чтобы не появился маршрут подсети
                            // без метки программы, и задаёт метрику выше физических адаптеров.
                            TunnelInterfaceConfig.Configure(luid, _parameters.TunAddress, _parameters.Mtu, replaceWrongPrefix: true);
                            Raise(new SshTunnelReady(luid));
                            return null;
                        }
                        catch (Win32Exception ex)
                        {
                            // Имя адаптера Windows отдаёт раньше, чем адаптер готов принять адрес (и некоторое время
                            // после исчезновения прежнего): настройка повторяется, пока не выйдет срок.
                            last = ex;
                        }
                    }

                    await Task.Delay(AdapterPoll, _stop.Token).ConfigureAwait(false);
                }

                ChildProcessJob.KillQuietly(_process);
                return last is null
                    ? "Движок не создал сетевой адаптер за отведённое время."
                    : FormattableString.Invariant($"Адаптер туннеля не настроен за отведённое время: {last.Message} (код {last.NativeErrorCode}).");
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or Win32Exception)
            {
                ChildProcessJob.KillQuietly(_process);
                return $"Не удалось проверить сетевой адаптер SSH: {ex.Message}";
            }
        }

        private void Raise(SshTunnelEvent value)
        {
            // После SshTunnelExited событий нет: вывод, который дочитывается дольше срока, отбрасывается.
            lock (_raise)
            {
                if (_ended)
                {
                    return;
                }

                _ended = value is SshTunnelExited;
                try
                {
                    _onEvent(value);
                }
                catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
                {
                    // Получатель уже остановлен (служба завершается): событие некому обработать.
                }
            }
        }
    }
}
