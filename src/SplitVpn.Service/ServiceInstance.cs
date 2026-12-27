using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SplitVpn.Service;

/// <summary>Что делать при запуске SplitVpn.Service.exe без команды восстановления.</summary>
public enum LaunchDecision
{
    /// <summary>Запуск службы: её запустил диспетчер служб или разработчик явным ключом <see cref="ServiceInstance.ConsoleOption"/>.</summary>
    Run,

    /// <summary>Запуск из консоли без ключа: отказ с подсказкой.</summary>
    RefuseConsole,
}

/// <summary>
/// Единственный экземпляр службы. Второй координатор рядом со службой переписал бы в HKLM имя канала управления (пульт и
/// командная строка пошли бы к нему, а после его выхода — на мёртвое имя), уборка остатков завершила бы рабочие процессы
/// движка SSH настоящей службы, и оба процесса параллельно сверяли бы WFP, маршруты и DNS и писали один state.json.
/// Поэтому служба запускается только диспетчером служб (или явным ключом для разработки) и только под глобальным
/// мьютексом. Команды восстановления (emergency-off, emergency-on, recover) разбираются раньше и мьютекс не берут: по
/// замыслу они работают рядом с запущенной службой (останавливают её) или без неё.
/// </summary>
public static class ServiceInstance
{
    /// <summary>Ключ разработки: запуск службы в консоли (Ctrl+C — остановка). Хосту не передаётся.</summary>
    public const string ConsoleOption = "--console";

    /// <summary>
    /// Мьютекс единственного экземпляра. Пространство Global\ общее для всех сеансов, а мьютекс в нём может создать и
    /// обычный пользователь (SeCreateGlobalPrivilege нужно только для объектов-разделов): пока служба остановлена, имя
    /// может занять посторонний. Поэтому занятое имя само по себе ещё не второй экземпляр - см. <see cref="InstanceTrust"/>.
    /// </summary>
    public const string MutexName = @"Global\SplitVpn.Service.Instance";

    /// <summary>Код выхода: запуск из консоли без <see cref="ConsoleOption"/>.</summary>
    public const int RefusedExitCode = 2;

    /// <summary>Код выхода: служба уже запущена (мьютекс занят) или мьютекс не создан.</summary>
    public const int BusyExitCode = 3;

    /// <summary>
    /// Сколько ждать мьютекса. Прежний процесс службы после SERVICE_STOPPED ещё сбрасывает журнал и выходит, а установщик
    /// при обновлении и команда emergency-on запускают новую службу сразу: отказ без ожидания сорвал бы её запуск (MSI —
    /// ошибка 1920 и откат обновления). Диспетчер служб ждёт подключения процесса 30 с — ожидание укладывается.
    /// </summary>
    public static readonly TimeSpan AcquireWait = TimeSpan.FromSeconds(10);

    public const string ConsoleRefusal =
        "SplitVpn.Service.exe — служба Windows «Раздельный VPN»; её запускает диспетчер служб (sc start SplitVpn), а не консоль. "
        + "Команды для запуска вручную от имени администратора: emergency-off, emergency-on, recover. "
        + "Для разработки служба запускается в консоли ключом " + ConsoleOption + " (только когда установленная служба остановлена).";

    public const string BusyText = "Служба «Раздельный VPN» уже запущена другим процессом SplitVpn.Service.exe: второй экземпляр не запускается.";

    /// <summary>Решение по аргументам и тому, запущен ли процесс диспетчером служб.</summary>
    public static LaunchDecision Decide(IReadOnlyList<string> args, bool isWindowsService)
    {
        ArgumentNullException.ThrowIfNull(args);
        return isWindowsService || HasConsoleOption(args) ? LaunchDecision.Run : LaunchDecision.RefuseConsole;
    }

    /// <summary>Аргументы для хоста — без <see cref="ConsoleOption"/>: разбор командной строки хоста принял бы его за ключ настройки со значением.</summary>
    public static string[] HostArguments(IReadOnlyList<string> args)
    {
        ArgumentNullException.ThrowIfNull(args);
        return args.Where(a => !IsConsoleOption(a)).ToArray();
    }

    private static bool HasConsoleOption(IReadOnlyList<string> args) => args.Any(IsConsoleOption);

    private static bool IsConsoleOption(string argument) => string.Equals(argument, ConsoleOption, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Захватывает место единственного экземпляра не дольше <paramref name="wait"/>; null - занято или недоступно (причина -
    /// в <paramref name="problem"/>). Захваченное держится до выхода процесса: владеет им поток, который его захватил (в
    /// службе - главный поток, он живёт до конца процесса), а выход процесса освобождает его и без Dispose. Мьютекс,
    /// брошенный упавшим процессом, - свободен. Если имя занял посторонний, экземпляр всё равно захвачен, а предупреждение
    /// уходит туда же, куда ранние сообщения: журнала службы в этот момент ещё нет.
    /// </summary>
    public static InstanceLock? TryAcquire(string name, TimeSpan wait, out string? problem)
    {
        var instance = TryAcquire(name, wait, InstanceTrust.ForCurrentProcess(), out problem);
        if (instance?.Warning is { } warning)
        {
            ReportEarly(warning, Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService(),
                System.Diagnostics.EventLogEntryType.Warning);
        }

        return instance;
    }

    /// <summary>
    /// Порядок: сначала закрытый мьютекс (<see cref="PrivateMutex"/>), который посторонний занять не может, затем
    /// <paramref name="name"/>. Второй нужен ради прежних версий: они знают только его, и при обновлении новая служба ждёт
    /// по нему выхода прежней. Занятый <paramref name="name"/> означает второй экземпляр, если объект создан доверенным
    /// владельцем; объект постороннего при захваченном закрытом мьютексе службу не останавливает. Без закрытого мьютекса
    /// (процесс без прав администратора, сбой его создания) отличить постороннего нельзя, и занятое имя - отказ.
    /// </summary>
    internal static InstanceLock? TryAcquire(string name, TimeSpan wait, InstanceTrust? trust, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(name);
        problem = null;
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        PrivateMutex? guard = null;
        string? guardProblem = null;
        if (trust is not null)
        {
            guard = PrivateMutex.TryOpen(name[(name.LastIndexOf('\\') + 1)..], trust.Boundary, out guardProblem);
            if (guard is not null && !Wait(guard.Mutex, wait))
            {
                guard.Dispose(owned: false);
                problem = "закрытый мьютекс экземпляра (" + name + ") занят другим процессом";
                return null;
            }
        }

        Mutex? mutex = null;
        string conflict;
        try
        {
            mutex = MutexAcl.Create(initiallyOwned: false, name, out _, CreateSecurity());
            var remaining = wait - System.Diagnostics.Stopwatch.GetElapsedTime(started);
            if (Wait(mutex, remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero))
            {
                return new InstanceLock(mutex, guard, warning: null);
            }

            conflict = "мьютекс " + name + " занят другим процессом";
            var owner = mutex.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (guard is null || trust!.IsTrustedOwner(owner))
            {
                mutex.Dispose();
                guard?.Dispose(owned: true);
                problem = conflict + (guardProblem is null ? "" : "; " + guardProblem);
                return null;
            }

            conflict += ", его создал " + (owner?.Value ?? "неизвестный владелец");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            // Объект с этим именем уже есть, но без прав на него или другого типа. Экземпляр службы любой версии даёт права
            // SYSTEM и администраторам, поэтому для процесса с такими правами это не он.
            conflict = "мьютекс " + name + " недоступен: " + ex.Message;
            if (guard is null)
            {
                mutex?.Dispose();
                problem = conflict + (guardProblem is null ? "" : "; " + guardProblem);
                return null;
            }
        }

        mutex?.Dispose();
        return new InstanceLock(mutex: null, guard,
            "Имя единственного экземпляра службы «Раздельный VPN» занято посторонней программой (" + conflict
            + "). Второго экземпляра службы нет, запуск продолжается.");
    }

    /// <summary>true - мьютекс наш, в том числе брошенный прежним процессом, который завершился, не освободив его.</summary>
    private static bool Wait(Mutex mutex, TimeSpan wait)
    {
        try
        {
            return mutex.WaitOne(wait);
        }
        catch (AbandonedMutexException)
        {
            return true;
        }
    }

    /// <summary>Права только SYSTEM и Administrators (и <paramref name="extra"/>, если граница закрытого мьютекса другая).</summary>
    internal static MutexSecurity CreateSecurity(SecurityIdentifier? extra = null)
    {
        var security = new MutexSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(sid, null), MutexRights.FullControl, AccessControlType.Allow));
        }

        if (extra is not null)
        {
            security.AddAccessRule(new MutexAccessRule(extra, MutexRights.FullControl, AccessControlType.Allow));
        }

        return security;
    }

    /// <summary>
    /// Сообщение до появления журнала службы: в консоль, а у процесса под диспетчером служб (консоли нет) — ещё и в журнал
    /// «Приложение» Windows от источника хоста. Сбой записи не мешает выходу.
    /// </summary>
    public static void ReportEarly(string text, bool isWindowsService,
        System.Diagnostics.EventLogEntryType type = System.Diagnostics.EventLogEntryType.Error)
    {
        try
        {
            Console.Error.WriteLine(text);
        }
        catch (IOException)
        {
        }

        if (!isWindowsService)
        {
            return;
        }

        try
        {
            System.Diagnostics.EventLog.WriteEntry("SplitVpn.Service", text, type);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or System.ComponentModel.Win32Exception
            or System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
        }
    }
}

/// <summary>
/// Кому верить при проверке единственного экземпляра: кто может войти в границу закрытого мьютекса и чей объект с общим
/// именем считается объектом службы.
/// </summary>
internal sealed record InstanceTrust(SecurityIdentifier Boundary, IReadOnlyList<SecurityIdentifier> Owners)
{
    /// <summary>
    /// null - процесс без прав администратора (запуск разработчиком): закрытый мьютекс ему недоступен. Собственная учётная
    /// запись среди владельцев - на случай, когда объект создал такой же процесс, а не SYSTEM или Administrators.
    /// </summary>
    public static InstanceTrust? ForCurrentProcess()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        return identity.User is { } user && new WindowsPrincipal(identity).IsInRole(administrators)
            ? new InstanceTrust(administrators, [new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), administrators, user])
            : null;
    }

    public bool IsTrustedOwner(SecurityIdentifier? owner) => owner is not null && Owners.Contains(owner);
}

/// <summary>Захваченное место единственного экземпляра. Dispose вызывает поток, который его захватил.</summary>
public sealed class InstanceLock : IDisposable
{
    private readonly Mutex? _mutex;
    private readonly PrivateMutex? _guard;

    internal InstanceLock(Mutex? mutex, PrivateMutex? guard, string? warning)
    {
        _mutex = mutex;
        _guard = guard;
        Warning = warning;
    }

    /// <summary>Общее имя занял посторонний: экземпляр держится только на закрытом мьютексе. null - всё обычно.</summary>
    public string? Warning { get; }

    public void Dispose()
    {
        _mutex?.ReleaseMutex();
        _mutex?.Dispose();
        _guard?.Dispose(owned: true);
    }
}

/// <summary>
/// Мьютекс в закрытом пространстве имён Windows. Граница пространства - группа (для службы Administrators): создать или
/// открыть его может только процесс, в токене которого эта группа включена. Обычный пользователь и администратор без
/// повышения не займут имя заранее и не закроют к нему доступ, чем бы ни было занято имя в Global\.
/// </summary>
internal sealed class PrivateMutex
{
    private const int ErrorAlreadyExists = 183;

    private readonly nint _namespace;

    private PrivateMutex(nint handle, Mutex mutex)
    {
        _namespace = handle;
        Mutex = mutex;
    }

    public Mutex Mutex { get; }

    /// <summary>null - пространство или мьютекс не создать и не открыть, причина - в <paramref name="problem"/>.</summary>
    public static PrivateMutex? TryOpen(string name, SecurityIdentifier boundary, out string? problem)
    {
        problem = null;
        nint handle = 0;
        try
        {
            // Пространство определяет граница (имя и группа), а псевдоним - лишь приставка имён внутри процесса; повторно
            // занять его в том же процессе нельзя, поэтому он каждый раз свой.
            var alias = "SplitVpn" + Guid.NewGuid().ToString("N");
            handle = OpenNamespace(name, alias, boundary);
            return new PrivateMutex(handle, MutexAcl.Create(initiallyOwned: false, alias + @"\Instance", out _, ServiceInstance.CreateSecurity(boundary)));
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            if (handle != 0)
            {
                ClosePrivateNamespace(handle, 0);
            }

            problem = "закрытый мьютекс экземпляра недоступен: " + ex.Message;
            return null;
        }
    }

    public void Dispose(bool owned)
    {
        if (owned)
        {
            Mutex.ReleaseMutex();
        }

        Mutex.Dispose();
        ClosePrivateNamespace(_namespace, 0);
    }

    private static nint OpenNamespace(string name, string alias, SecurityIdentifier boundary)
    {
        var descriptor = CreateBoundaryDescriptor(name, 0);
        if (descriptor == 0)
        {
            throw new Win32Exception();
        }

        var sid = new byte[boundary.BinaryLength];
        boundary.GetBinaryForm(sid, 0);
        var security = new RawSecurityDescriptor($"D:P(A;;GA;;;SY)(A;;GA;;;{boundary.Value})");
        var securityBytes = new byte[security.BinaryLength];
        security.GetBinaryForm(securityBytes, 0);
        var pinned = GCHandle.Alloc(securityBytes, GCHandleType.Pinned);
        try
        {
            if (!AddSIDToBoundaryDescriptor(ref descriptor, sid))
            {
                throw new Win32Exception();
            }

            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = pinned.AddrOfPinnedObject(),
            };
            // Между отказом создания и открытием прежний процесс мог закрыть пространство: тогда создание повторяется.
            for (var attempt = 0; ; attempt++)
            {
                var handle = CreatePrivateNamespace(ref attributes, descriptor, alias);
                var error = Marshal.GetLastPInvokeError();
                if (handle == 0 && error == ErrorAlreadyExists)
                {
                    handle = OpenPrivateNamespace(descriptor, alias);
                    error = Marshal.GetLastPInvokeError();
                }

                if (handle != 0)
                {
                    return handle;
                }

                if (attempt == 2)
                {
                    throw new Win32Exception(error);
                }
            }
        }
        finally
        {
            pinned.Free();
            DeleteBoundaryDescriptor(descriptor);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateBoundaryDescriptorW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint CreateBoundaryDescriptor(string name, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AddSIDToBoundaryDescriptor(ref nint descriptor, byte[] sid);

    [DllImport("kernel32.dll")]
    private static extern void DeleteBoundaryDescriptor(nint descriptor);

    [DllImport("kernel32.dll", EntryPoint = "CreatePrivateNamespaceW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint CreatePrivateNamespace(ref SecurityAttributes attributes, nint descriptor, string alias);

    [DllImport("kernel32.dll", EntryPoint = "OpenPrivateNamespaceW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint OpenPrivateNamespace(nint descriptor, string alias);

    [DllImport("kernel32.dll")]
    private static extern byte ClosePrivateNamespace(nint handle, uint flags);
}
