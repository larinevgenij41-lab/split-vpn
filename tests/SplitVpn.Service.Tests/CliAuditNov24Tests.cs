using System.Security.AccessControl;
using System.Security.Principal;
using SplitVpn.Cli;
using SplitVpn.Cli.Proto;
using SplitVpn.Core.Policy;
using SplitVpn.Core.Settings;

namespace SplitVpn.Service.Tests;

/// <summary>Аудит 24.11: коды возврата CLI, ревизия настроек, одноразовые файлы пароля, экспорт пароля.</summary>
public sealed class CliAuditNov24Tests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("splitvpn-cli-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public async Task Outage_CancellationDuringProbeStopsFurtherChecks()
    {
        using var source = new CancellationTokenSource();
        var probes = 0;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            SplitScenario.WaitForOutageAsync(TimeSpan.FromSeconds(3), () =>
            {
                probes++;
                source.Cancel();
                return Task.CompletedTask;
            }, source.Token));
        Assert.Equal(1, probes);
    }

    [Fact]
    public void NonNegativeOptions_DefaultOnlyWhenAbsent()
    {
        Assert.Equal(50, new CliArgs([]).NonNegativeIntOption("--last", 50));
        Assert.Equal(0, new CliArgs(["--last", "0"]).NonNegativeIntOption("--last", 50));
        Assert.Equal(20, new CliArgs(["--outage-seconds", "20"]).NonNegativeIntOption("--outage-seconds", 30));
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("2147483648")]
    [InlineData("oops")]
    public async Task NonNegativeOptions_InvalidInputIsUsageError(string raw)
    {
        var eventsError = await Assert.ThrowsAsync<ArgumentException>(() => ServiceCommands.EventsAsync(new CliArgs(["--last", raw])));
        Assert.Equal(2, CliExit.ForException(eventsError).Code);
        var outageError = Assert.Throws<ArgumentException>(() => new CliArgs(["--outage-seconds", raw]).NonNegativeIntOption("--outage-seconds", 30));
        Assert.Equal(2, CliExit.ForException(outageError).Code);
    }

    [Fact]
    public void UsageErrorsMapToCodeTwo()
    {
        Assert.Equal(2, CliExit.ForException(new ArgumentException("Требуется значение параметра --out")).Code);
        Assert.Equal(2, CliExit.ForException(new InputFileException("x.json", new UnauthorizedAccessException("нет доступа"))).Code);
        Assert.Equal(2, CliExit.ForException(new FileNotFoundException("нет файла", "x.json")).Code);
        Assert.Equal(1, CliExit.ForException(new InvalidOperationException("сбой")).Code);
    }

    [Fact]
    public void SettingsSetRequiresRevisionOrForce()
    {
        var file = Path.Combine(_directory, "settings.json");
        Assert.False(ServiceCommands.TryExpectedRevision(new CliArgs(["set", "--file", file]), file, out _));

        Assert.True(ServiceCommands.TryExpectedRevision(new CliArgs(["set", "--file", file, "--force"]), file, out var forced));
        Assert.Null(forced);

        Assert.True(ServiceCommands.TryExpectedRevision(new CliArgs(["set", "--file", file, "--revision", "ABC"]), file, out var explicitRevision));
        Assert.Equal("ABC", explicitRevision);
        Assert.False(ServiceCommands.TryExpectedRevision(new CliArgs(["set", "--file", file, "--revision", "ABC", "--force"]), file, out _));

        File.WriteAllText(ServiceCommands.RevisionPath(file), "DEF\r\n");
        Assert.True(ServiceCommands.TryExpectedRevision(new CliArgs(["set", "--file", file]), file, out var fromFile));
        Assert.Equal("DEF", fromFile);

        // --force не съедает позиционный аргумент после себя.
        Assert.Equal("set", new CliArgs(["--force", "set"]).Positional(0));
    }

    /// <summary>
    /// Ревизия после «settings set» — по отправленному, если прочитанное после записи с ним совпало; иначе (настройки
    /// успел изменить другой клиент) файл ревизии удаляется, а не получает ревизию чужого состояния.
    /// </summary>
    [Fact]
    public void RevisionFileFollowsWhatWasActuallySaved()
    {
        var file = Path.Combine(_directory, "settings.json");
        File.WriteAllText(ServiceCommands.RevisionPath(file), "OLD");
        var sent = new Core.Settings.AppSettings { AutoConnect = true };

        Assert.True(ServiceCommands.UpdateRevisionFile(file, sent, sent with { }));
        Assert.Equal(Core.Settings.SettingsSerializer.Revision(sent), File.ReadAllText(ServiceCommands.RevisionPath(file)));

        Assert.False(ServiceCommands.UpdateRevisionFile(file, sent, sent with { AutoConnect = false }));
        Assert.False(File.Exists(ServiceCommands.RevisionPath(file)));
    }

    [Fact]
    public void TurningOffProfileRetargetsRulesAndWarnsBeforeSaving()
    {
        var profile = new ConnectionProfile { Name = "Основное", Server = "vpn.example.org", UserName = "user", Role = ProfileRole.Primary };
        var secondary = new ConnectionProfile { Name = "Резервное", Server = "reserve.example.org", UserName = "user", Role = ProfileRole.Secondary };
        var removed = new TunnelGroupSetting { Name = "Один участник", Members = [profile.Id] };
        var retained = new TunnelGroupSetting { Name = "Два участника", Members = [profile.Id, secondary.Id] };
        var settings = new AppSettings
        {
            Profiles = [profile, secondary],
            Groups = [removed, retained],
            DefaultTarget = RouteTarget.Tunnel(profile.Id),
            Rules = [new UserRuleSetting { Cidr = "203.0.113.0/24", Target = RouteTarget.Group(removed.Id) }],
            DomainRules = [new DomainRuleSetting { Suffix = "example.org", Target = RouteTarget.Group(retained.Id) }],
        };
        using var warnings = new StringWriter();

        var updated = ServiceCommands.UpdateProfileSettings(settings, profile with { Role = ProfileRole.Off }, warnings);

        Assert.Equal(ProfileRole.Off, updated.Profile(profile.Id)!.Role);
        Assert.Equal(RouteTarget.Direct, updated.DefaultTarget);
        Assert.Equal(RouteTarget.Direct, Assert.Single(updated.Rules).Target);
        Assert.Equal(RouteTarget.Group(retained.Id), Assert.Single(updated.DomainRules).Target);
        Assert.Equal([secondary.Id], Assert.Single(updated.Groups).Members);
        Assert.True(SettingsValidator.Validate(updated).IsValid);
        Assert.Contains("мимо VPN", warnings.ToString(), StringComparison.Ordinal);
        Assert.Contains("Остальной интернет", warnings.ToString(), StringComparison.Ordinal);
        Assert.Contains("203.0.113.0/24", warnings.ToString(), StringComparison.Ordinal);
        Assert.Contains(retained.Name, warnings.ToString(), StringComparison.Ordinal);
        Assert.Contains(removed.Name, warnings.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void PasswordFileIsDeletedOnlyAfterServiceAccepted()
    {
        var file = Path.Combine(_directory, "password.txt");
        File.WriteAllText(file, "secret");

        ServiceCommands.ConsumePasswordFile(file, accepted: false);
        Assert.True(File.Exists(file));

        ServiceCommands.ConsumePasswordFile(file, accepted: true);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void ExportRefusesExistingFile()
    {
        var security = new FileSecurity();
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));

        var existing = Path.Combine(_directory, "existing.txt");
        File.WriteAllText(existing, "чужой файл");
        Assert.Null(CredsCommand.CreateExclusive(existing, security));
        Assert.Equal("чужой файл", File.ReadAllText(existing));

        var fresh = Path.Combine(_directory, "fresh.txt");
        using (var stream = CredsCommand.CreateExclusive(fresh, security))
        {
            Assert.NotNull(stream);
        }

        Assert.True(File.Exists(fresh));
    }

    [Fact]
    public void CredsDeleteCoversEverySlot()
    {
        Assert.Equal(2, CredsCommand.Slots.Select(ProtoContext.ProfileIdFor).Distinct().Count());
        Assert.Equal(2, CredsCommand.Slots.Select(ProtoContext.ProfilePathFor).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }
}
