using SplitVpn.Windows.SshTunnel;
using AliasState = SplitVpn.Windows.SshTunnel.SystemSshTunnelOps.AliasState;

namespace SplitVpn.Service.Tests;

/// <summary>Подготовка имени адаптера на подменённых обращениях к Windows: настоящие устройства и реестр не читаются.</summary>
public sealed class SshAliasPreparationTests
{
    private const string Primary = "SplitVpn SSH b4aacb63";
    private const string Spare = Primary + "-2";
    private const uint Refused = 0x13;
    private const ulong Luid = 10;

    [Theory]
    [InlineData(Refused, 0u, 0)]
    [InlineData(0u, Refused, 1)]
    public async Task RefusedRemovalDoesNotForbidFreeName(uint locate, uint uninstall, int uninstalls)
    {
        var windows = new FakeWindows { LocateResult = locate, UninstallResult = uninstall };

        Assert.Equal(AliasState.Free, await windows.PrepareAsync(Primary));
        Assert.Equal(uninstalls, windows.Uninstalls);
        Assert.Contains($"(CM {Refused})", Assert.Single(windows.Messages), StringComparison.Ordinal);
        Assert.Equal(Primary, await windows.SelectAsync());
    }

    [Theory]
    [InlineData(Refused, 0u)]
    [InlineData(0u, Refused)]
    public async Task RefusedRemovalWithRetainedPrimarySelectsSpare(uint locate, uint uninstall)
    {
        var windows = new FakeWindows { LocateResult = locate, UninstallResult = uninstall };
        windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));

        Assert.Equal(Spare, await windows.SelectAsync());
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(Refused)]
    public async Task DevicePresentAgainStopsPreparationWithoutUninstall(uint locate)
    {
        var windows = new FakeWindows { LocateResult = locate };
        windows.OnLocate = instance => windows.Present.Add(instance);

        await Assert.ThrowsAsync<IOException>(() => windows.PrepareAsync(Primary));
        Assert.Equal(0, windows.Uninstalls);
        Assert.Equal(0, windows.Cleanups);
    }

    [Fact]
    public async Task DeviceReturnedDuringRefusedUninstallStopsPreparation()
    {
        var windows = new FakeWindows { UninstallResult = Refused };
        windows.OnUninstall = () => windows.Present.Add(FakeWindows.Instance(Primary));

        await Assert.ThrowsAsync<IOException>(() => windows.PrepareAsync(Primary));
        Assert.Equal(0, windows.Cleanups);
    }

    /// <summary>Устройство вернулось после успешного удаления или во время чистки реестра, с оставшимся именем и без него.</summary>
    [Theory]
    [InlineData(Primary, false, false)]
    [InlineData(Primary, false, true)]
    [InlineData(Primary, true, false)]
    [InlineData(Primary, true, true)]
    [InlineData(Spare, false, false)]
    [InlineData(Spare, false, true)]
    [InlineData(Spare, true, false)]
    [InlineData(Spare, true, true)]
    public async Task DeviceReturnedDuringCleanupStopsPreparation(string name, bool afterUninstall, bool retained)
    {
        var windows = new FakeWindows();
        if (retained)
        {
            windows.Retain(name, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(name));
        }

        void Return(string cleaned)
        {
            if (cleaned == name) { windows.Present.Add(FakeWindows.Instance(name)); }
        }

        if (afterUninstall)
        {
            windows.OnUninstall = () => Return(windows.Preparing);
        }
        else
        {
            windows.OnCleanup = () => Return(windows.Preparing);
        }

        await Assert.ThrowsAsync<IOException>(() => windows.PrepareAsync(name));
        windows.Present.Clear();
        await Assert.ThrowsAsync<IOException>(windows.SelectAsync);
    }

    /// <summary>Основное имя уже проверено, а его устройство вернулось (или стало неизвестно) при подготовке резервного.</summary>
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(false, false, true)]
    [InlineData(false, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, false, false)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, true, true)]
    public async Task PrimaryReturnedWhileSpareIsPreparedStopsSelection(bool primaryRetained, bool registryRefused, bool unknown)
    {
        var windows = new FakeWindows();
        if (primaryRetained)
        {
            windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));
        }

        windows.OnCleanup = () =>
        {
            if (windows.Preparing != Spare) { return; }
            (unknown ? windows.Unknown : windows.Present).Add(FakeWindows.Instance(Primary));
            if (registryRefused) { throw new UnauthorizedAccessException("отказ"); }
        };

        await Assert.ThrowsAsync<IOException>(windows.SelectAsync);
        Assert.Equal(2, windows.Cleanups);
    }

    [Theory]
    [InlineData(false, Primary)]
    [InlineData(true, Spare)]
    public async Task RefusedRegistryCleanupOfSpareLeavesChoiceToNames(bool primaryRetained, string expected)
    {
        foreach (Exception refusal in new Exception[] { new UnauthorizedAccessException("отказ"), new System.Security.SecurityException("отказ") })
        {
            var windows = new FakeWindows();
            if (primaryRetained)
            {
                windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));
            }

            windows.OnCleanup = () =>
            {
                if (windows.Preparing == Spare) { throw refusal; }
            };

            Assert.Equal(expected, await windows.SelectAsync());
            Assert.Single(windows.Messages, m => m.Contains("запись реестра", StringComparison.Ordinal) && m.Contains(Spare, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task UnknownPresenceDuringRegistryCleanupStopsPreparation()
    {
        var windows = new FakeWindows { OnCleanup = () => throw new IOException("состояние устройства неизвестно") };

        await Assert.ThrowsAsync<IOException>(windows.SelectAsync);
    }

    [Fact]
    public async Task CancellationAfterLocateStopsBeforeUninstall()
    {
        using var cancel = new CancellationTokenSource();
        var windows = new FakeWindows { OnLocate = _ => cancel.Cancel() };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => windows.PrepareAsync(Primary, cancel.Token));
        Assert.Equal(0, windows.Uninstalls);
        Assert.Equal(0, windows.Cleanups);
    }

    [Fact]
    public async Task SameLuidWithoutGuidIsOwnRetainedName()
    {
        var windows = new FakeWindows();
        windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));
        windows.OnCleanup = () => windows.Guids.Remove(Luid);

        Assert.Equal(AliasState.RemovedDevice, await windows.PrepareAsync(Primary));
        windows.Guids[Luid] = SystemSshTunnelOps.SingTunInterfaceGuid(Primary);
        Assert.Equal(Spare, await windows.SelectAsync());
    }

    [Fact]
    public async Task OtherLuidWithoutGuidIsOccupied()
    {
        var windows = new FakeWindows();
        windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));
        windows.OnCleanup = () => windows.Luids[Primary] = Luid + 1;

        Assert.Equal(AliasState.Occupied, await windows.PrepareAsync(Primary));
    }

    [Theory]
    [InlineData(Luid)]
    [InlineData(Luid + 1)]
    public async Task ForeignGuidAfterCleanupIsOccupied(ulong remaining)
    {
        var windows = new FakeWindows();
        windows.Retain(Primary, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(Primary));
        windows.OnCleanup = () => windows.Retain(Primary, remaining, new Guid("11111111-2222-3333-4444-555555555555"));

        Assert.Equal(AliasState.Occupied, await windows.PrepareAsync(Primary));
    }

    [Theory]
    [InlineData(Primary, Spare)]
    [InlineData(Spare, Primary)]
    public async Task VanishedSiblingKeepsNameRetainedInBothDirections(string name, string sibling)
    {
        var windows = new FakeWindows();
        windows.Retain(name, Luid, SystemSshTunnelOps.SingTunInterfaceGuid(sibling));

        Assert.Equal(AliasState.RemovedDevice, await windows.PrepareAsync(name));
        Assert.Equal(name == Primary ? Spare : Primary, await windows.SelectAsync());

        windows.Present.Add(FakeWindows.Instance(sibling));
        Assert.Equal(AliasState.Occupied, await windows.PrepareAsync(name));
    }

    private sealed class FakeWindows
    {
        public Dictionary<string, ulong> Luids { get; } = [];
        public Dictionary<ulong, Guid> Guids { get; } = [];
        public HashSet<string> Present { get; } = [];

        /// <summary>Устройства, о которых Windows не даёт ответа.</summary>
        public HashSet<string> Unknown { get; } = [];
        public List<string> Messages { get; } = [];
        public uint LocateResult { get; init; }
        public uint UninstallResult { get; init; }
        public Action<string>? OnLocate { get; set; }
        public Action? OnUninstall { get; set; }
        public Action? OnCleanup { get; set; }
        public int Uninstalls { get; private set; }
        public int Cleanups { get; private set; }

        /// <summary>Имя, которое готовится сейчас.</summary>
        public string Preparing { get; private set; } = "";

        public static string Instance(string name) => $@"SWD\Wintun\{SystemSshTunnelOps.SingTunInterfaceGuid(name):B}";

        public void Retain(string name, ulong luid, Guid owner)
        {
            Luids[name] = luid;
            Guids[luid] = owner;
        }

        public Task<AliasState> PrepareAsync(string name, CancellationToken? token = null)
        {
            Preparing = name;
            return SystemSshTunnelOps.PrepareAliasAsync(name, Windows(), Messages.Add, token ?? TestContext.Current.CancellationToken);
        }

        public Task<string> SelectAsync() => SystemSshTunnelOps.SelectAliasAsync(Primary, name => PrepareAsync(name), IsPresent);

        private bool IsPresent(string instance) =>
            Unknown.Contains(instance) ? throw new IOException("состояние устройства неизвестно") : Present.Contains(instance);

        private SystemSshTunnelOps.AliasSystem Windows() => new(
            FindLuid: name => Luids.TryGetValue(name, out var luid) ? luid : null,
            InterfaceGuid: luid => Guids.TryGetValue(luid, out var guid) ? guid : null,
            DevicePresent: IsPresent,
            LocatePhantom: instance =>
            {
                OnLocate?.Invoke(instance);
                return (LocateResult, 1);
            },
            UninstallDevice: _ =>
            {
                Uninstalls++;
                OnUninstall?.Invoke();
                return UninstallResult;
            },
            RemoveStaleEntries: (_, _, _) =>
            {
                Cleanups++;
                OnCleanup?.Invoke();
            },
            OpenForCleanup: _ => throw new InvalidOperationException("Присутствующего устройства в этих проверках нет."));
    }
}
