using System.Security.AccessControl;
using System.Security.Principal;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using SplitVpn.Service.Diagnostics;

namespace SplitVpn.Service.Tests;

/// <summary>Запуск службы: только диспетчером служб или ключом разработки, один экземпляр; необработанные исключения — в журнал.</summary>
public sealed class ServiceInstanceTests
{
    [Theory]
    [InlineData(true, new string[0], LaunchDecision.Run)]
    [InlineData(true, new[] { "--console" }, LaunchDecision.Run)]
    [InlineData(false, new string[0], LaunchDecision.RefuseConsole)]
    [InlineData(false, new[] { "--environment", "Development" }, LaunchDecision.RefuseConsole)]
    [InlineData(false, new[] { "--console" }, LaunchDecision.Run)]
    [InlineData(false, new[] { "--CONSOLE" }, LaunchDecision.Run)]
    [InlineData(false, new[] { "console" }, LaunchDecision.RefuseConsole)]
    public void Decide_RunsOnlyUnderScmOrWithConsoleOption(bool isWindowsService, string[] args, LaunchDecision expected) =>
        Assert.Equal(expected, ServiceInstance.Decide(args, isWindowsService));

    /// <summary>Ключ разработки хосту не передаётся: разбор командной строки хоста съел бы следующий аргумент как значение.</summary>
    [Fact]
    public void HostArguments_DropConsoleOption()
    {
        Assert.Equal(["--environment", "Development"], ServiceInstance.HostArguments(["--console", "--environment", "Development"]));
        Assert.Empty(ServiceInstance.HostArguments(["--Console"]));
    }

    [Fact]
    public void ConsoleRefusal_NamesRecoveryCommandsAndConsoleOption()
    {
        Assert.Contains("emergency-off", ServiceInstance.ConsoleRefusal, StringComparison.Ordinal);
        Assert.Contains(ServiceInstance.ConsoleOption, ServiceInstance.ConsoleRefusal, StringComparison.Ordinal);
        Assert.NotEqual(0, ServiceInstance.RefusedExitCode);
        Assert.NotEqual(0, ServiceInstance.BusyExitCode);
    }

    /// <summary>
    /// Второй экземпляр мьютекс не получает (занят, а без прав администратора ещё и закрыт явными правами); после выхода
    /// первого мьютекс снова свободен. Имя случайное: настоящее держит установленная служба.
    /// </summary>
    [Fact]
    public void TryAcquire_SecondInstanceRefused_FreeAfterFirstReleases()
    {
        var name = @"Local\SplitVpn.Test." + Guid.NewGuid().ToString("N");
        var first = ServiceInstance.TryAcquire(name, TimeSpan.Zero, out var firstProblem);
        Assert.NotNull(first);
        Assert.Null(firstProblem);

        InstanceLock? second = null;
        string? secondProblem = null;
        var other = new Thread(() => second = ServiceInstance.TryAcquire(name, TimeSpan.FromMilliseconds(100), out secondProblem));
        other.Start();
        other.Join();
        Assert.Null(second);
        Assert.Contains(name, secondProblem, StringComparison.Ordinal);

        first.Dispose();

        Assert.True(OnThread(() => Acquires(() => ServiceInstance.TryAcquire(name, TimeSpan.Zero, out _))));
    }

    /// <summary>
    /// Имя занял посторонний (владелец объекта не SYSTEM, не Administrators и не учётная запись службы): служба
    /// запускается с предупреждением, а настоящий второй экземпляр по-прежнему получает отказ.
    /// </summary>
    [Fact]
    public void TryAcquire_ForeignOwnerHoldsName_StartsWithWarningAndStillRefusesSecondInstance()
    {
        var name = RandomName();
        using var squatter = new Mutex(initiallyOwned: true, name);

        AssertStartsDespiteSquatter(name);
        squatter.ReleaseMutex();
    }

    /// <summary>Посторонний закрыл доступ к своему объекту: владельца не прочитать, но объект службы доступ бы дал.</summary>
    [Fact]
    public void TryAcquire_AccessDenied_StartsWithWarningAndStillRefusesSecondInstance()
    {
        var name = RandomName();
        var denied = new MutexSecurity();
        denied.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        using var squatter = MutexAcl.Create(initiallyOwned: true, name, out _, denied);
        Assert.Throws<UnauthorizedAccessException>(() => Mutex.OpenExisting(name));

        AssertStartsDespiteSquatter(name);
        squatter.ReleaseMutex();
    }

    /// <summary>Под именем мьютекса стоит объект другого типа: экземпляр службы такого не создаёт.</summary>
    [Fact]
    public void TryAcquire_NameTakenByOtherObjectType_StartsWithWarning()
    {
        var name = RandomName();
        using var squatter = new EventWaitHandle(false, EventResetMode.ManualReset, name);

        AssertStartsDespiteSquatter(name);
    }

    /// <summary>Без закрытого мьютекса (процесс без прав администратора) постороннего не отличить: недоступное имя - отказ.</summary>
    [Fact]
    public void TryAcquire_WithoutTrust_RefusesOnAccessDenied()
    {
        var name = RandomName();
        var denied = new MutexSecurity();
        denied.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        using var squatter = MutexAcl.Create(initiallyOwned: false, name, out _, denied);

        Assert.Null(ServiceInstance.TryAcquire(name, TimeSpan.Zero, trust: null, out var problem));
        Assert.Contains(name, problem, StringComparison.Ordinal);
    }

    /// <summary>
    /// Прежняя версия знает только общее имя: пока её процесс жив, новая получает отказ, а если он вышел за время
    /// ожидания (обновление) - запускается без предупреждения.
    /// </summary>
    [Fact]
    public void TryAcquire_PreviousVersion_IsDetectedAndAwaited()
    {
        var name = RandomName();
        var trust = Trust(Self);
        using var previous = new Mutex(initiallyOwned: true, name);

        string? problem = null;
        Assert.Null(OnThread(() => ServiceInstance.TryAcquire(name, TimeSpan.FromMilliseconds(100), trust, out problem)));
        Assert.Contains(name, problem, StringComparison.Ordinal);

        string? warning = "не запущена";
        var update = new Thread(() =>
        {
            using var instance = ServiceInstance.TryAcquire(name, TimeSpan.FromSeconds(30), trust, out _);
            warning = instance is null ? "отказ" : instance.Warning;
        });
        update.Start();
        Thread.Sleep(200);
        previous.ReleaseMutex();
        update.Join();
        Assert.Null(warning);
    }

    /// <summary>
    /// Закрытое пространство переживает создавший его экземпляр, пока открыто следующим: третий экземпляр не создаёт
    /// рядом второе такое же и получает отказ, хотя общее имя всё время занято посторонним.
    /// </summary>
    [Fact]
    public void TryAcquire_GuardSurvivesHandover()
    {
        var name = RandomName();
        var trust = Trust(LocalSystem);
        using var squatter = new EventWaitHandle(false, EventResetMode.ManualReset, name);
        var first = ServiceInstance.TryAcquire(name, TimeSpan.Zero, trust, out _);
        Assert.NotNull(first);

        using var acquired = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var secondStarted = false;
        var second = new Thread(() =>
        {
            using var instance = ServiceInstance.TryAcquire(name, TimeSpan.FromSeconds(30), trust, out _);
            secondStarted = instance is not null;
            acquired.Set();
            release.Wait();
        });
        second.Start();
        Thread.Sleep(200);
        first.Dispose();
        acquired.Wait(TestContext.Current.CancellationToken);
        try
        {
            Assert.True(secondStarted);
            Assert.Null(ServiceInstance.TryAcquire(name, TimeSpan.Zero, trust, out _));
        }
        finally
        {
            release.Set();
            second.Join();
        }
    }

    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);

    private static SecurityIdentifier Self
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User!;
        }
    }

    /// <summary>Граница - своя учётная запись: группа Administrators тесту без повышения недоступна.</summary>
    private static InstanceTrust Trust(params SecurityIdentifier[] owners) => new(Self, owners);

    private static string RandomName() => @"Global\SplitVpn.Test." + Guid.NewGuid().ToString("N");

    private static void AssertStartsDespiteSquatter(string name)
    {
        // Объект «постороннего» создал сам тест, поэтому своей учётной записи среди доверенных владельцев нет.
        var trust = Trust(LocalSystem);
        using var instance = new HeldInstance(() => ServiceInstance.TryAcquire(name, TimeSpan.FromMilliseconds(100), trust, out _));
        Assert.NotNull(instance.Value);
        Assert.Contains(name, instance.Value.Warning, StringComparison.Ordinal);

        string? problem = null;
        Assert.Null(OnThread(() => ServiceInstance.TryAcquire(name, TimeSpan.FromMilliseconds(100), trust, out problem)));
        Assert.Contains("закрытый мьютекс экземпляра (" + name + ") занят", problem, StringComparison.Ordinal);
    }

    private static bool Acquires(Func<InstanceLock?> acquire)
    {
        using var instance = acquire();
        return instance is not null;
    }

    /// <summary>Мьютекс принадлежит потоку: «другой процесс» в тестах - другой поток.</summary>
    private static T OnThread<T>(Func<T> action)
    {
        T result = default!;
        var thread = new Thread(() => result = action());
        thread.Start();
        thread.Join();
        return result;
    }

    /// <summary>Экземпляр, захваченный отдельным потоком и освобождаемый им же.</summary>
    private sealed class HeldInstance : IDisposable
    {
        private readonly ManualResetEventSlim _release = new();
        private readonly Thread _thread;

        public HeldInstance(Func<InstanceLock?> acquire)
        {
            using var ready = new ManualResetEventSlim();
            _thread = new Thread(() =>
            {
                using var instance = acquire();
                Value = instance;
                ready.Set();
                _release.Wait();
            });
            _thread.Start();
            ready.Wait();
        }

        public InstanceLock? Value { get; private set; }

        public void Dispose()
        {
            _release.Set();
            _thread.Join();
            _release.Dispose();
        }
    }

    [Fact]
    public void Unhandled_WritesFatalFlushesAndReportsToConsole()
    {
        var sink = new ListSink();
        using var logger = new LoggerConfiguration().WriteTo.Sink(sink).CreateLogger();
        var flushed = 0;
        var console = new List<string>();

        ServiceCrash.OnUnhandled(new InvalidOperationException("поток событий"), logger, () => flushed++, console.Add);

        var fatal = Assert.Single(sink.Events);
        Assert.Equal(LogEventLevel.Fatal, fatal.Level);
        Assert.IsType<InvalidOperationException>(fatal.Exception);
        Assert.Equal(1, flushed);
        Assert.Contains(console, line => line.Contains("поток событий", StringComparison.Ordinal));
    }

    /// <summary>Обработчик сам не бросает: сбой сброса журнала не подменяет исходную причину завершения.</summary>
    [Fact]
    public void Unhandled_FlushFailure_DoesNotThrow()
    {
        using var logger = new LoggerConfiguration().CreateLogger();
        ServiceCrash.OnUnhandled("не исключение", logger, () => throw new IOException("диск"), _ => throw new IOException("консоль"));
    }

    [Fact]
    public void Unobserved_IsLoggedAndObserved()
    {
        var sink = new ListSink();
        using var logger = new LoggerConfiguration().WriteTo.Sink(sink).CreateLogger();
        var args = new UnobservedTaskExceptionEventArgs(new AggregateException(new IOException("фон")));

        ServiceCrash.OnUnobserved(args, logger);

        Assert.True(args.Observed);
        Assert.Equal(LogEventLevel.Warning, Assert.Single(sink.Events).Level);
    }

    private sealed class ListSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];

        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }
}
