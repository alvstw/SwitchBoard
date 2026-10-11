using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using SwitchBoard.Machine.MacOS.Tests.Posture;

namespace SwitchBoard.Machine.MacOS.Tests;

/// <summary>The sources as a program composes them: which there are, what each answers for, and where it reads.</summary>
public sealed class MacOSPostureRegistrationTests
{
    private static readonly ServiceProviderOptions Checked = new() { ValidateOnBuild = true, ValidateScopes = true };

    [Fact]
    public void The_eight_sources_of_posture_are_registered_and_each_is_made_once()
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider(Checked);

        var sources = provider.GetServices<IProtectionSource>().ToList();

        Assert.Equal(
            [
                typeof(SystemIntegritySource), typeof(SealedVolumeSource), typeof(GatekeeperSource), typeof(MalwareDataSource),
                typeof(AutomaticUpdatesSource), typeof(SharingServicesSource), typeof(LoginWindowSource), typeof(AdministratorsSource),
            ],
            sources.Select(source => source.GetType()));
        Assert.Equal(sources, provider.GetServices<IProtectionSource>());
        Assert.IsType<RunningSystem>(provider.GetRequiredService<IRunningSystem>());
    }

    [Fact]
    public void Registering_them_twice_registers_none_of_them_twice()
    {
        using var provider = new ServiceCollection().AddMacOSPosture().AddMacOSPosture().BuildServiceProvider(Checked);

        Assert.Equal(8, provider.GetServices<IProtectionSource>().Count());
    }

    // Every protection has exactly one source: none is left unread for want of one, and none is answered twice.
    [Fact]
    public void Between_them_they_answer_for_every_protection_exactly_once()
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider(Checked);

        var answered = provider.GetServices<IProtectionSource>().SelectMany(source => source.Answers).Select(answer => answer.Protection).ToList();

        Assert.Equal(Enum.GetValues<Protection>().Order(), answered.Order());
    }

    // Each source says which versions of macOS it was verified on, and a place it reads from is a call's name or
    // a path written in full, from the root, with no directory that is one of the system's own links.
    [Fact]
    public void Each_says_which_versions_it_was_verified_on_and_reads_from_a_named_call_or_a_real_path()
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider(Checked);
        var sources = provider.GetServices<IProtectionSource>().ToList();

        Assert.All(sources, source =>
        {
            Assert.Equal("macOS 27.0.1", source.VerifiedOn.ToString());
            Assert.NotEmpty(source.Name);
        });

        var places = sources.SelectMany(source => source.Answers).Select(answer => answer.Source).Distinct().ToList();
        var paths = places.Where(place => place.StartsWith('/')).ToList();
        Assert.Equal(["csr_get_active_config", "getgrnam(\"admin\")", "statfs(\"/\")", "sysctl security.mac.asp.policy.gatekeeper_enabled"], places.Except(paths).Order(StringComparer.Ordinal));
        Assert.Equal(6, paths.Count);
        Assert.All(paths, path =>
        {
            Assert.True(path.StartsWith("/private/var/", StringComparison.Ordinal) || path.StartsWith("/Library/", StringComparison.Ordinal), $"'{path}' is not under a real directory.");
            Assert.DoesNotContain("..", path, StringComparison.Ordinal);
            Assert.True(path.Length <= PostureConsts.MaxSourceLength);

            // What a configuration profile manages is kept in a place of its own, and that place is not read:
            // a reading says what the one file it names states, and says no more than that.
            Assert.DoesNotContain("Managed Preferences", path, StringComparison.Ordinal);
        });
    }

    // The whole adapter on the Mac the tests run on, as the daemon asks it: every source it registers and the
    // macOS it says this Mac runs, through the module's own record, so each source is asked against the
    // module's deadline and what it answers is verified only on a version it is verified on. Whatever this Mac
    // says, every protection is answered for, and nothing throws.
    [Fact]
    public async Task As_composed_every_source_answers_on_this_Mac()
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider(Checked);

        var readings = await RealSources.AskAsync(provider.GetRequiredService<IRunningSystem>(), [.. provider.GetServices<IProtectionSource>()]);

        Assert.Equal(Enum.GetValues<Protection>().Order(), readings.Select(reading => reading.Protection).Order());
    }

    // SECURITY INVARIANT: on a version of macOS nobody verified, and where the version cannot be told, every real
    // source is asked all the same, and nothing it answers stands protected. The real sources are asked here as
    // if this Mac ran such a version: each answers or says why it could not, none throws, and no reading is
    // verified, whatever this Mac says.
    [Theory]
    [InlineData("9999.0")]
    [InlineData("11.0")]
    [InlineData(null)]
    public async Task As_composed_on_a_version_nobody_verified_every_source_is_asked_and_nothing_stands_protected(string? running)
    {
        using var provider = new ServiceCollection().AddMacOSPosture().BuildServiceProvider(Checked);

        var readings = await RealSources.AskAsync(new ToldToRun(running), [.. provider.GetServices<IProtectionSource>()]);

        Assert.Equal(Enum.GetValues<Protection>().Length, readings.Count);
        Assert.All(readings, reading =>
        {
            Assert.False(reading.Verified);
            Assert.Equal("macOS 27.0.1", reading.VerifiedOn!.ToString());
            Assert.NotEqual(ReadingStanding.Protected, reading.Standing);
        });
    }

    /// <summary>A macOS this Mac is said to run, in place of the one it does.</summary>
    private sealed class ToldToRun(string? version) : IRunningSystem
    {
        public CSharpFunctionalExtensions.Maybe<MacOSVersion> Version() =>
            version is null ? CSharpFunctionalExtensions.Maybe<MacOSVersion>.None : MacOSVersion.Create(version).Value;
    }

    // The group of administrators is registered with the real flat file beside the real call.
    [Fact]
    public void The_group_of_administrators_is_read_with_the_flat_file_it_is_told_apart_from()
    {
        Assert.Equal("/private/etc/group", AdministratorsSource.FlatFile);
        Assert.Equal("admin", AdministratorsSource.Group);
    }
}
