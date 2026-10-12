using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

public sealed class MaintenanceTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const string EngineJob = "local.switchboard.engine";
    private const string DaemonJob = "local.switchboard.daemon";
    private const string WebJob = "local.switchboard.web";

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private async Task InstalledAsync()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);

        // From here on the only engine running is SwitchBoard's own.
        _sandbox.System.ProcessListing = $"600 {_sandbox.Real($"{Prefix}/engine/current/mihomo")} -d {_sandbox.Real($"{Prefix}/engine-home")}\n";
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.Asked.Clear();
    }

    private async Task InstalledWithFormerAddressAsync(string address)
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"),
            ControllerLockdownTests.Configuration.Replace("127.0.0.1:9090", $"'{address}'", StringComparison.Ordinal));
        _sandbox.Controller.LocalAddresses.Add(global::System.Net.IPAddress.Parse(address[..address.LastIndexOf(':')].Trim('[', ']')));
        await InstalledAsync();
        Assert.Equal(address, _sandbox.Record().FormerTcpController);
        _sandbox.Controller.LocalAddresses.Clear();
        _sandbox.Controller.FormerAddress = ControllerAnswer.Open;
    }

    [Theory]
    [InlineData("192.0.2.20:9097")]
    [InlineData("[2001:db8::20]:9097")]
    public async Task A_plan_after_adoption_is_not_blocked_by_an_address_this_Mac_no_longer_holds(string address)
    {
        await InstalledWithFormerAddressAsync(address);

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);

        Assert.DoesNotContain("BLOCKED", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Empty(_sandbox.Controller.Asked);
        Assert.Equal(address, _sandbox.Record().FormerTcpController);
    }

    // SECURITY INVARIANT: verifying an adopted configuration never sends to an address this Mac no longer holds.
    [Theory]
    [InlineData("192.0.2.20:9097")]
    [InlineData("[2001:db8::20]:9097")]
    public async Task Verify_after_adoption_sends_nothing_to_an_address_this_Mac_no_longer_holds(string address)
    {
        await InstalledWithFormerAddressAsync(address);

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        Assert.Contains($"ok      no engine controller answers openly at {address}", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain(_sandbox.Controller.Asked, asked => asked.StartsWith("probe ", StringComparison.Ordinal) || asked.StartsWith("configs at ", StringComparison.Ordinal));
        Assert.Empty(_sandbox.System.Actions);
    }

    // SECURITY INVARIANT: upgrading an adopted configuration sends nothing to its former controller address.
    [Theory]
    [InlineData("192.0.2.20:9097")]
    [InlineData("[2001:db8::20]:9097")]
    public async Task An_upgrade_after_adoption_succeeds_without_sending_to_an_address_this_Mac_no_longer_holds(string address)
    {
        await InstalledWithFormerAddressAsync(address);
        _sandbox.WriteBundle("1.1.0");

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat(_sandbox.Layout.CurrentRelease).LinkTarget);
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
        Assert.Equal(address, _sandbox.Record().FormerTcpController);
        Assert.DoesNotContain(_sandbox.Controller.Asked, asked => asked.StartsWith("probe ", StringComparison.Ordinal) || asked.StartsWith("configs at ", StringComparison.Ordinal));
        Assert.Contains("The engine was not touched", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_sound_installation_verifies_and_verifying_changes_nothing()
    {
        await InstalledAsync();
        var files = _sandbox.InstalledFiles().ToDictionary(file => file, file => File.GetLastWriteTimeUtc(_sandbox.Root + file));

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        Assert.DoesNotContain("FAILED", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("change ", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("ok      no engine controller answers openly at 127.0.0.1:9090", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("ok      the dashboard is served on port 7781", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Equal(files, _sandbox.InstalledFiles().ToDictionary(file => file, file => File.GetLastWriteTimeUtc(_sandbox.Root + file)));
    }

    // SECURITY INVARIANT: an installation in which the engine can again be steered without SwitchBoard is not sound.
    [Fact]
    public async Task An_installation_whose_old_controller_address_answers_openly_does_not_verify()
    {
        await InstalledAsync();
        _sandbox.Controller.FormerAddress = ControllerAnswer.Open;

        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));

        Assert.Contains("FAILED  no engine controller answers openly at 127.0.0.1:9090", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Something_that_demands_a_secret_at_the_old_address_is_pointed_out_but_is_what_an_open_engine_ui_looks_like()
    {
        await InstalledAsync();
        _sandbox.Controller.FormerAddress = ControllerAnswer.DemandsSecret;

        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        Assert.Contains("something there demands a secret", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_installation_that_is_not_running_or_was_changed_on_disk_does_not_verify()
    {
        await InstalledAsync();

        _sandbox.Controller.DaemonIsHealthy = false;
        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains("FAILED  the daemon answers on port 7780", _sandbox.Said, StringComparison.Ordinal);
        _sandbox.Controller.DaemonIsHealthy = true;

        _sandbox.System.LoadedJobs.Remove(EngineJob);
        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains("FAILED  the engine job is loaded", _sandbox.Said, StringComparison.Ordinal);
        _sandbox.System.LoadedJobs.Add(EngineJob);

        _sandbox.Controller.DashboardIsServed = false;
        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains("FAILED  the dashboard is served on port 7781", _sandbox.Said, StringComparison.Ordinal);
        _sandbox.Controller.DashboardIsServed = true;

        File.AppendAllText(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.engine.plist"), "<!-- edited -->");
        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));
        Assert.Contains("change  /Library/LaunchDaemons/local.switchboard.engine.plist is current", _sandbox.Said, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the binary root runs is the copy that staging hashed. It is hashed again whenever the
    // installation is checked, and a file that is no longer that copy is said, and is not run to check anything.
    [Fact]
    public async Task An_installed_engine_binary_that_no_longer_matches_its_recorded_hash_does_not_verify_and_is_not_run()
    {
        await InstalledAsync();
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);

        var wasRun = Path.Combine(_sandbox.Elsewhere, "the-changed-binary-was-run");
        Directory.CreateDirectory(_sandbox.Elsewhere);
        File.WriteAllText(_sandbox.Real($"{Prefix}/engine/current/mihomo"), $"#!/bin/sh\n/usr/bin/touch '{wasRun}'\necho 'test is successful'\n");

        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));

        Assert.Contains("BLOCKED A root-owned copy of the engine binary is installed", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{Prefix}/engine/current/mihomo is not the engine binary that was staged: its SHA-256 begins ", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($", and what was hashed at staging begins {_sandbox.Record().EngineSha256[..16]}.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("BLOCKED The installed engine accepts the adopted configuration", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(File.Exists(wasRun));

        // Neither does anything else that would run it or build on it.
        Assert.False(Stage.Apply(_sandbox.NewRun()));
        _sandbox.WriteBundle("1.1.0");
        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));
        Assert.False(File.Exists(wasRun));
        Assert.Empty(_sandbox.System.Actions);

        // The way back is the one that is said: staging, with the engine binary that was adopted named again,
        // installs the copy afresh.
        _sandbox.WriteBundle("1.0.0");
        _sandbox.Settings = _sandbox.Settings with { EngineBinary = _sandbox.EngineBinary };
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.False(File.Exists(wasRun));
    }

    [Fact]
    public async Task An_engine_link_that_selects_another_binary_does_not_verify()
    {
        await InstalledAsync();
        var other = _sandbox.Real($"{Prefix}/engine/versions/0000000000000000");
        Directory.CreateDirectory(other);
        File.Copy(_sandbox.Real($"{Prefix}/engine/current/mihomo"), Path.Combine(other, "mihomo"));
        File.AppendAllText(Path.Combine(other, "mihomo"), "# another binary\n");
        _sandbox.System.ReplaceLink($"{Prefix}/engine/current", "versions/0000000000000000");

        Assert.False(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None));

        Assert.Contains("is not the engine binary that was staged", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_upgrade_installs_the_new_release_restarts_the_daemon_and_the_web_gateway_and_never_the_engine()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal("<html>dashboard 1.1.0</html>", _sandbox.ReadInstalled($"{Prefix}/current/dashboard/index.html"));
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
        Assert.NotNull(_sandbox.Record().CutOverAt);
        Assert.Contains("The daemon and the web gateway run release 1.1.0. The engine was not touched.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_upgrade_whose_daemon_does_not_come_up_goes_back_to_the_release_that_worked()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        _sandbox.Controller.DaemonIsHealthy = false;

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Equal([$"restart {DaemonJob}", $"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("1.0.0", _sandbox.Record().Version);
        Assert.Contains("Going back to 1.0.0.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_upgrade_whose_web_gateway_does_not_serve_the_dashboard_goes_back_as_well()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        _sandbox.Controller.DashboardIsServed = false;

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}", $"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Contains("The web gateway did not serve the dashboard on release 1.1.0.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_upgrade_to_the_release_already_installed_restarts_nothing()
    {
        await InstalledAsync();

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Empty(_sandbox.System.Actions);
        Assert.Contains("is the one already installed. Nothing was restarted.", _sandbox.Said, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: an installation only moves forward. An older release is one whose faults are known.
    [Theory]
    [InlineData("1.1.0", "1.0.0")]
    [InlineData("1.1.0", "1.0.9-beta.1")]
    [InlineData("1.1.0-dev.20261012T004502Z", "1.0.0")]
    [InlineData("1.1.0", "1.1.0-beta.2")]
    [InlineData("1.1.0-beta.1", "1.1.0-alpha.3")]
    [InlineData("2.0.0", "1.9.9")]
    public async Task An_upgrade_to_a_release_older_than_the_one_installed_is_refused_and_says_to_use_rollback(string installed, string offered)
    {
        using var sandbox = await InstalledAsAsync(installed);
        sandbox.WriteBundle(offered);

        Assert.False(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Contains($"Release {offered} is older than release {installed}, which is installed, and an installation does not go backwards.", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("To go back to the release that was installed before this one, use 'rollback'.", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(sandbox.Real($"{Prefix}/releases/{offered}")));
        Assert.Equal($"releases/{installed}", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(installed, sandbox.Record().Version);
        Assert.Empty(sandbox.System.Actions);
    }

    // The rule is held where a release is installed, so that no other command does what 'upgrade' refuses:
    // staging an older release would select it, and the next restart would run it.
    [Fact]
    public async Task Staging_an_older_release_over_the_one_installed_is_blocked_and_the_plan_says_so_first()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.WriteBundle("1.0.0");

        Assert.False(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains("BLOCKED This release is not older than the one installed", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Release 1.0.0 is older than release 1.1.0, which is installed", _sandbox.Said, StringComparison.Ordinal);

        Assert.False(Stage.Apply(_sandbox.NewRun()));
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));

        // The way back is the one that is said, and it works.
        Assert.True(Maintenance.Rollback(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
    }

    [Fact]
    public async Task A_release_whose_name_says_nothing_about_its_age_is_not_installed_over_another()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("nightly");

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Contains("Release nightly cannot be placed before or after release 1.0.0, which is installed: one of the two names is not a version.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/releases/nightly")));
        Assert.Empty(_sandbox.System.Actions);
    }

    // ---- what is kept, and what is deleted ------------------------------------------------------------------------

    // 'rollback' goes back one release and to nothing older, so an installation keeps the current release and
    // the one before. The plan shows what will be deleted before it is.
    [Fact]
    public async Task Releases_older_than_the_one_before_are_deleted_by_the_run_that_installs_a_new_one_and_the_plan_shows_it_first()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        Assert.Equal(["1.0.0", "1.1.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));
        Assert.DoesNotContain("Removed", _sandbox.Said, StringComparison.Ordinal);

        _sandbox.WriteBundle("1.2.0");
        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains(
            $"  change  Only the current release and the one before are kept\n          delete {Prefix}/releases/1.0.0: 'rollback' goes back one release, and to nothing older\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.Equal(["1.0.0", "1.1.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Contains($"Removed {Prefix}/releases/1.0.0.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(["1.1.0", "1.2.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));
        Assert.Equal(("1.2.0", "1.1.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));

        // Nothing is left to do, and the way back still works.
        Assert.True(await Maintenance.VerifyAsync(_sandbox.NewRun(), CancellationToken.None), _sandbox.Said);
        Assert.True(Maintenance.Rollback(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("daemon 1.1.0", _sandbox.ReadInstalled($"{Prefix}/current/daemon/SwitchBoard.Daemon"));
    }

    // The deletion is stopped halfway: a release that is no longer used cannot be removed. The new release was
    // selected by then, and nothing was restarted on it, so the old one is selected and recorded again. What is
    // selected is what runs, and the same command finishes the upgrade once the cause is gone.
    [Fact]
    public async Task An_upgrade_that_cannot_delete_an_unused_release_leaves_the_running_release_selected_and_is_finished_by_running_it_again()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.WriteBundle("1.2.0");

        // Nothing can be taken out of a directory that may not be written.
        var held = _sandbox.Real($"{Prefix}/releases/1.0.0/daemon");
        File.SetUnixFileMode(held, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));
        }
        finally
        {
            File.SetUnixFileMode(held, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.Contains("This step failed: ", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("could not be removed", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Staging did not finish, so release 1.1.0 is selected again. It is the one that runs: nothing was restarted.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
        Assert.Empty(_sandbox.System.Actions);

        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.Equal("releases/1.2.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(["1.1.0", "1.2.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));
    }

    // After going back, the release that was left is the one before. A newer one then replaces it: it is
    // neither the current release nor the one 'rollback' would go to.
    [Fact]
    public async Task A_release_that_was_gone_back_from_is_deleted_when_another_takes_its_place()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        Assert.True(Maintenance.Rollback(_sandbox.NewRun()), _sandbox.Said);
        Assert.Equal(["1.0.0", "1.1.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));

        _sandbox.WriteBundle("1.2.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal(["1.0.0", "1.2.0"], _sandbox.System.ListDirectory($"{Prefix}/releases"));
        Assert.Equal(("1.2.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
    }

    // SECURITY INVARIANT: only what the installer itself made is deleted, and never through a link.
    [Fact]
    public async Task Only_release_directories_the_installer_made_are_deleted_and_none_through_a_link()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        // What looks like a release from outside, reached through a link that was put among the releases.
        var outside = Path.Combine(_sandbox.Elsewhere, "0.8.0");
        Directory.CreateDirectory(outside);
        File.Copy(_sandbox.Real($"{Prefix}/releases/1.0.0/manifest.json"), Path.Combine(outside, "manifest.json"));
        File.WriteAllText(Path.Combine(outside, "precious"), "not SwitchBoard's");
        Directory.CreateSymbolicLink(_sandbox.Real($"{Prefix}/releases/0.8.0"), outside);

        // A directory with no manifest, one whose manifest names another release, one nobody recorded as root's,
        // and a file.
        Directory.CreateDirectory(_sandbox.Real($"{Prefix}/releases/notes"));
        Directory.CreateDirectory(_sandbox.Real($"{Prefix}/releases/0.9.0"));
        File.Copy(_sandbox.Real($"{Prefix}/releases/1.0.0/manifest.json"), _sandbox.Real($"{Prefix}/releases/0.9.0/manifest.json"));
        Directory.CreateDirectory(_sandbox.Real($"{Prefix}/releases/0.7.0"));
        File.WriteAllText(_sandbox.Real($"{Prefix}/releases/0.7.0/manifest.json"), """{"version":"0.7.0","files":[]}""");
        File.WriteAllText(_sandbox.Real($"{Prefix}/releases/0.6.0"), "a file");

        _sandbox.WriteBundle("1.2.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal(["0.6.0", "0.7.0", "0.8.0", "0.9.0", "1.1.0", "1.2.0", "notes"], _sandbox.System.ListDirectory($"{Prefix}/releases"));
        Assert.True(File.Exists(Path.Combine(outside, "precious")));
        Assert.True(File.Exists(Path.Combine(outside, "manifest.json")));
    }

    // The first release kept each program as a set of files run through "dotnet". Its services are defined
    // differently, so moving a link from it to this layout, or back, would start them on files that are not there.
    [Fact]
    public async Task An_installed_release_that_is_laid_out_differently_is_neither_upgraded_in_place_nor_gone_back_to()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.Actions.Clear();

        // Make 1.0.0 look like a release of the old kind.
        File.Move(_sandbox.Real($"{Prefix}/releases/1.0.0/{Layout.DaemonProgram}"), _sandbox.Real($"{Prefix}/releases/1.0.0/daemon/SwitchBoard.Daemon.dll"));

        Assert.False(Maintenance.Rollback(_sandbox.NewRun()));
        Assert.Contains("is laid out differently from this one and cannot be gone back to", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);

        // And the other way round: the installed one is of the old kind, and a new one is offered.
        File.Move(_sandbox.Real($"{Prefix}/releases/1.1.0/{Layout.DaemonProgram}"), _sandbox.Real($"{Prefix}/releases/1.1.0/daemon/SwitchBoard.Daemon.dll"));
        _sandbox.WriteBundle("1.2.0");

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));
        Assert.Contains("cannot be upgraded in place", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real($"{Prefix}/releases/1.2.0")));
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Empty(_sandbox.System.Actions);
    }

    // Upgrading in place is supported from one release onwards, and the installer names it. An older
    // installation, or one whose name says nothing about its age, is left exactly as it is.
    [Theory]
    [InlineData("0.2.0")]
    [InlineData("0.1.9")]
    [InlineData("0.2")]
    [InlineData("nightly")]
    public async Task An_installation_older_than_the_oldest_upgradable_release_is_not_upgraded(string installed)
    {
        using var sandbox = await InstalledAsAsync(installed);
        sandbox.WriteBundle("9.0.0");

        Assert.False(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Contains($"is older than {Layout.OldestUpgradable}, the oldest release that can be upgraded in place", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(sandbox.Real($"{Prefix}/releases/9.0.0")));
        Assert.Equal($"releases/{installed}", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Empty(sandbox.System.Actions);
    }

    [Theory]
    [InlineData(Layout.OldestUpgradable)]
    [InlineData(Layout.OldestUpgradable + "-dev.20261001T000000Z")]
    [InlineData("0.3.0-beta.1")]
    [InlineData("0.3.0")]
    [InlineData("1.0.0")]
    public async Task An_installation_of_the_oldest_upgradable_release_or_a_later_one_is_upgraded(string installed)
    {
        using var sandbox = await InstalledAsAsync(installed);
        sandbox.WriteBundle("9.0.0");

        Assert.True(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick), sandbox.Said);

        Assert.Equal("releases/9.0.0", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(installed, sandbox.Record().PreviousVersion);
    }

    private static async Task<Sandbox> InstalledAsAsync(string version)
    {
        var sandbox = new Sandbox(version);
        Assert.True(Stage.Apply(sandbox.NewRun()), sandbox.Said);
        Assert.True(await Cutover.RunAsync(sandbox.NewRun(), false, CancellationToken.None, Quick), sandbox.Said);
        sandbox.System.ProcessListing = $"600 {sandbox.Real($"{Prefix}/engine/current/mihomo")} -d {sandbox.Real($"{Prefix}/engine-home")}\n";
        sandbox.System.Actions.Clear();
        sandbox.Controller.Asked.Clear();
        sandbox.Controller.BoundTo.Clear();
        return sandbox;
    }

    // ---- a release and what it is started with ----------------------------------------------------------------------

    private const string DaemonPlist = "/Library/LaunchDaemons/local.switchboard.daemon.plist";
    private const string WebPlist = "/Library/LaunchDaemons/local.switchboard.web.plist";
    private const string EnginePlist = "/Library/LaunchDaemons/local.switchboard.engine.plist";
    private const string Wrapper = "/usr/local/bin/switchboard";
    private const string Kept = Prefix + "/state/definitions";

    private static readonly string[] LoadedAgain = [$"bootout {DaemonJob}", $"bootstrap {DaemonJob}", $"bootout {WebJob}", $"bootstrap {WebJob}"];

    // The release this one can be upgraded from binds its own ports, serves in the plain, and knows of no
    // identity. Everything this release adds to such an installation is shown before anything is done, and
    // then added: launchd reads a job's definition, and makes the sockets it holds for it, when the job is
    // loaded, so the two jobs are loaded again and not merely restarted.
    [Fact]
    public async Task An_upgrade_from_a_release_before_the_identities_shows_everything_it_adds_and_then_adds_it()
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();
        sandbox.WriteBundle("0.3.0");

        Assert.True(Stage.Plan(sandbox.NewRun()), sandbox.Said);
        foreach (var shown in new[]
        {
            $"  change  {Prefix}/run/daemon is root:_switchboard 750",
            $"  change  {Prefix}/run/daemon/scratch is _switchboard:_switchboard 700",
            $"  change  {Prefix}/run/web is root:_switchboard_web 750",
            $"  change  {Prefix}/run/web/scratch is _switchboard_web:_switchboard_web 700",
            $"  change  {Prefix}/identity is root:wheel 755",
            $"  change  {Prefix}/identity/daemon is root:_switchboard 750",
            $"  change  {Prefix}/identity/web is root:_switchboard_web 750",
            "  change  /Library/Logs/SwitchBoard/daemon is _switchboard:admin 750",
            "  change  /Library/Logs/SwitchBoard/web is _switchboard_web:admin 750",
            "          make the daemon's key and certificate\n",
            "          make the dashboard's key and certificate. Each account that opens the dashboard then trusts it for itself: switchboard platform dashboard trust\n",
            $"  change  What the installed release is started with is kept, so that 'rollback' puts it back with the release\n          keep the job definitions and the command of release 0.2.1 in {Kept}/0.2.1\n",
            $"  change  {DaemonPlist} is current (daemon job)\n          replace {DaemonPlist}\n",
            $"  change  {WebPlist} is current (web gateway job)\n          replace {WebPlist}\n",
            $"  change  {Wrapper} is current (operator command)\n          replace {Wrapper}\n",
            "  'upgrade' to release 0.3.0 also makes the daemon's key and certificate again, as with every release, and loads again the job of a program whose definition changed.",
            "  The dashboard is served at https://switchboard.localhost:7781.",
        })
        {
            Assert.Contains(shown, sandbox.Said, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("BLOCKED", sandbox.Said, StringComparison.Ordinal);
        Assert.False(Directory.Exists(sandbox.Real($"{Prefix}/identity")));
        Assert.False(Directory.Exists(sandbox.Real(Kept)));
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));

        Assert.True(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick), sandbox.Said);

        // Both jobs were loaded again, from definitions that have launchd hold their ports and name their identities.
        Assert.Equal(LoadedAgain, sandbox.System.Actions);
        Assert.Contains("<key>Sockets</key>", sandbox.ReadInstalled(DaemonPlist), StringComparison.Ordinal);
        Assert.Contains($"<string>{Prefix}/identity/dashboard.crt</string>", sandbox.ReadInstalled(WebPlist), StringComparison.Ordinal);
        Assert.Contains("platform", sandbox.ReadInstalled(Wrapper), StringComparison.Ordinal);
        Assert.Equal(("0.3.0", "0.2.1"), (sandbox.Record().Version, sandbox.Record().PreviousVersion));

        // Each program was asked for by the key that was made for it a moment ago, and made once.
        Assert.Equal(
            [("daemon", sandbox.InstalledPin($"{Prefix}/identity/daemon.crt")!.Value), ("dashboard", sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt")!.Value)],
            sandbox.Controller.BoundTo);
        Assert.DoesNotContain("Making the daemon's key and certificate again", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("      switchboard platform dashboard trust\n", sandbox.Said, StringComparison.Ordinal);

        // What the release before was started with is kept as it was, as root's own files.
        Assert.Equal(["0.2.1"], sandbox.System.ListDirectory(Kept));
        Assert.Equal(["daemon.plist", "engine.plist", "switchboard", "web.plist"], sandbox.System.ListDirectory($"{Kept}/0.2.1"));
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled($"{Kept}/0.2.1/daemon.plist"));
        Assert.Equal(before[WebPlist], sandbox.ReadInstalled($"{Kept}/0.2.1/web.plist"));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled($"{Kept}/0.2.1/switchboard"));
        Assert.Equal(sandbox.ReadInstalled(EnginePlist), sandbox.ReadInstalled($"{Kept}/0.2.1/engine.plist"));
        Assert.All(sandbox.System.ListDirectory($"{Kept}/0.2.1"), name => Assert.True(sandbox.System.Stat($"{Kept}/0.2.1/{name}").Is(PathKind.File, "root", "wheel", 644)));

        Assert.True(await Maintenance.VerifyAsync(sandbox.NewRun(), CancellationToken.None), sandbox.Said);
    }

    // A release goes back together with what it is started with. One that binds its own ports does not start
    // under a definition that has launchd hold them, so its own definitions and its own command are put back,
    // and the jobs are loaded again from them. The identities stay: that release does not look at them, and a
    // later upgrade serves with the dashboard's again, so no account has to trust another certificate.
    [Fact]
    public async Task Going_back_to_a_release_from_before_the_identities_puts_back_what_it_was_started_with_and_leaves_the_identities()
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();
        sandbox.WriteBundle("0.3.0");
        Assert.True(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick), sandbox.Said);
        var after = new[] { DaemonPlist, WebPlist, Wrapper }.ToDictionary(path => path, sandbox.ReadInstalled);
        var dashboard = sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt");
        var daemon = sandbox.InstalledPin($"{Prefix}/identity/daemon.crt");
        sandbox.System.Actions.Clear();

        Assert.True(Maintenance.Rollback(sandbox.NewRun(), Quick), sandbox.Said);

        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));
        Assert.Equal(before[WebPlist], sandbox.ReadInstalled(WebPlist));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled(Wrapper));
        Assert.True(sandbox.System.Stat(DaemonPlist).Is(PathKind.File, "root", "wheel", 644));
        Assert.True(sandbox.System.Stat(Wrapper).Is(PathKind.File, "root", "wheel", 755));
        Assert.Equal(LoadedAgain, sandbox.System.Actions);
        Assert.Equal("releases/0.2.1", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("0.2.1", "0.3.0"), (sandbox.Record().Version, sandbox.Record().PreviousVersion));
        Assert.Contains($"Put back, as release 0.2.1 was started with them: {DaemonPlist}, {WebPlist}, {Wrapper}.", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("The daemon and the web gateway now run release 0.2.1. The engine was not touched.", sandbox.Said, StringComparison.Ordinal);

        // The identities are left, and said to be.
        Assert.Contains($"Release 0.2.1 serves without the keys and certificates in {Prefix}/identity. They are left as they are: a later 'upgrade' uses the dashboard's again,", sandbox.Said, StringComparison.Ordinal);

        // So is the store of the release gone back from. The one gone back to starts an empty one of its own.
        Assert.Contains("Release 0.2.1 keeps a store of its own, and none is there", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Release 0.2.1 starts an empty one. Issue its tokens again.", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("The store of the release gone back from is left as it is, and a later 'upgrade' uses it again.", sandbox.Said, StringComparison.Ordinal);
        Assert.Equal((daemon, dashboard), (sandbox.InstalledPin($"{Prefix}/identity/daemon.crt"), sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt")));
        Assert.True(File.Exists(sandbox.Real($"{Prefix}/identity/web/dashboard.key")));

        // What the newer release is started with is kept in turn, and nothing else.
        Assert.Equal(["0.3.0"], sandbox.System.ListDirectory(Kept));
        Assert.Equal(after[DaemonPlist], sandbox.ReadInstalled($"{Kept}/0.3.0/daemon.plist"));

        // Going back can itself be gone back on.
        sandbox.System.Actions.Clear();
        Assert.True(Maintenance.Rollback(sandbox.NewRun(), Quick), sandbox.Said);
        Assert.Equal(after, new[] { DaemonPlist, WebPlist, Wrapper }.ToDictionary(path => path, sandbox.ReadInstalled));
        Assert.Equal(LoadedAgain, sandbox.System.Actions);
        Assert.Equal(["0.2.1"], sandbox.System.ListDirectory(Kept));
        Assert.DoesNotContain("serves without the keys", sandbox.Said, StringComparison.Ordinal);

        // And after going back for good, a later upgrade serves the dashboard with the certificate an account
        // already trusts, and makes the daemon's again as with every release.
        Assert.True(Maintenance.Rollback(sandbox.NewRun(), Quick), sandbox.Said);
        sandbox.Controller.DaemonPresents = null;
        sandbox.Controller.DashboardPresents = null;
        Assert.True(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick), sandbox.Said);
        Assert.Equal(dashboard, sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt"));
        Assert.NotEqual(daemon, sandbox.InstalledPin($"{Prefix}/identity/daemon.crt"));
        Assert.DoesNotContain("switchboard platform dashboard trust", sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(after[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));
    }

    // Unproven until it has run under real launchd, so it fails well: when a program does not come up on the
    // new release the installer says which check it made, which key it held the answer to, what it saw, and
    // the last of what the program said, and then goes back, with what the release before was started with.
    [Fact]
    public async Task An_upgrade_from_before_whose_daemon_does_not_come_up_says_what_it_saw_and_goes_back_whole()
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();
        sandbox.WriteBundle("0.3.0");
        sandbox.Controller.DaemonIsHealthy = false;
        File.WriteAllText(
            sandbox.Real("/Library/Logs/SwitchBoard/daemon.log"),
            string.Concat(Enumerable.Range(1, 30).Select(line => $"line {line} of what the daemon said\n"))
            + "a line that would \u001b[31msteer a terminal\n"
            + new string('x', 400) + "\n"
            + "launchd started this program and did not hand over its sockets (error 3). It does not bind a port for itself.\n");

        Assert.False(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick));

        var said = sandbox.Said;
        Assert.Contains("The daemon did not answer on release 0.3.0. See /Library/Logs/SwitchBoard/daemon.log. Going back to 0.2.1.", said, StringComparison.Ordinal);
        Assert.Contains(
            $"  The check: GET https://127.0.0.1:7780/health, accepted only from the key of {Prefix}/identity/daemon.crt, {sandbox.InstalledPin($"{Prefix}/identity/daemon.crt")}.\n"
            + "  What it saw last: nothing accepts a connection on port 7780.\n"
            + "  The last of /Library/Logs/SwitchBoard/daemon.log, which takes what the daemon says before it can log:\n",
            said,
            StringComparison.Ordinal);
        Assert.Contains("    launchd started this program and did not hand over its sockets (error 3). It does not bind a port for itself.\n  The daemon's own log is in /Library/Logs/SwitchBoard/daemon.\n", said, StringComparison.Ordinal);

        // What a program wrote is input: a bounded number of lines, each cut to a length, and nothing in them
        // reaches the terminal as anything but text.
        Assert.Contains("    line 22 of what the daemon said\n", said, StringComparison.Ordinal);
        Assert.DoesNotContain("line 21 of what the daemon said", said, StringComparison.Ordinal);
        Assert.Contains("    a line that would ?[31msteer a terminal\n", said, StringComparison.Ordinal);
        Assert.DoesNotContain('\u001b', said);
        Assert.Contains("    " + new string('x', 300) + " [cut]\n", said, StringComparison.Ordinal);

        // Gone back whole: the release, the record, and what the release is started with, loaded again.
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));
        Assert.Equal(before[WebPlist], sandbox.ReadInstalled(WebPlist));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled(Wrapper));
        Assert.Equal("releases/0.2.1", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("0.2.1", "0.3.0"), (sandbox.Record().Version, sandbox.Record().PreviousVersion));
        Assert.Equal([$"bootout {DaemonJob}", $"bootstrap {DaemonJob}", .. LoadedAgain], sandbox.System.Actions);
        Assert.Equal(["/usr/bin/tail"], sandbox.System.Ran.Where(program => program.Contains("tail", StringComparison.Ordinal)));
    }

    // SECURITY INVARIANT: going back restores every job the upgrade unloaded, on the earlier definition.
    [Theory]
    [InlineData(DaemonJob, false)]
    [InlineData(WebJob, false)]
    [InlineData(DaemonJob, true)]
    [InlineData(WebJob, true)]
    public async Task An_upgrade_whose_replacement_cannot_be_loaded_loads_the_earlier_job_again_and_says_if_that_is_refused(string refused, bool refuseEarlier)
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();
        foreach (var definition in new[] { sandbox.Layout.DaemonPlist, sandbox.Layout.WebPlist })
        {
            Assert.True(sandbox.System.BootstrapJob(definition).Succeeded);
        }

        var loadedBefore = new Dictionary<string, string>(sandbox.System.LoadedDefinitions);
        sandbox.WriteBundle("0.3.0");
        sandbox.System.Actions.Clear();
        sandbox.System.RefuseBootstrap = path => Path.GetFileNameWithoutExtension(path) == refused
            && (refuseEarlier || sandbox.ReadInstalled(path).Contains("<key>Sockets</key>", StringComparison.Ordinal));

        Assert.False(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Equal("releases/0.2.1", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("0.2.1", sandbox.Record().Version);
        Assert.Equal(before, before.Keys.ToDictionary(path => path, sandbox.ReadInstalled));
        if (refuseEarlier)
        {
            Assert.Contains($"launchd did not start the {(refused == DaemonJob ? "daemon" : "web gateway")} again on release 0.2.1", sandbox.Said, StringComparison.Ordinal);
            Assert.Contains("Release 0.2.1 is selected. The engine was not touched.", sandbox.Said, StringComparison.Ordinal);
            Assert.DoesNotContain("The daemon and the web gateway now run release 0.2.1", sandbox.Said, StringComparison.Ordinal);
        }
        else
        {
            Assert.Equal(new[] { EngineJob, DaemonJob, WebJob }.Order(), sandbox.System.LoadedJobs.Order());
            Assert.Equal(loadedBefore, sandbox.System.LoadedDefinitions);
        }

        Assert.Contains($"bootstrap {refused} (refused)", sandbox.System.Actions);
        Assert.DoesNotContain($"bootout {EngineJob}", sandbox.System.Actions);
        Assert.DoesNotContain($"restart {EngineJob}", sandbox.System.Actions);
    }

    // Stopped halfway: the new job definitions are written and a later step fails. Nothing was restarted, so
    // the old release is selected again, and so is what it is started with: at the next start of the Mac
    // launchd would otherwise load the new definitions for the old programs.
    [Fact]
    public async Task An_upgrade_from_before_that_stops_after_writing_job_definitions_puts_them_back_and_is_finished_by_running_it_again()
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();
        sandbox.WriteBundle("0.3.0");

        // The command cannot be replaced where nothing may be written. It is the step after the job definitions.
        var held = sandbox.Real("/usr/local/bin");
        File.SetUnixFileMode(held, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            Assert.False(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick));
        }
        finally
        {
            File.SetUnixFileMode(held, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.Contains($"  change  {WebPlist} is current (web gateway job)\n          replace {WebPlist}\n", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("This step failed: ", sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Staging did not finish, so release 0.2.1 is selected again. It is the one that runs: nothing was restarted.", sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));
        Assert.Equal(before[WebPlist], sandbox.ReadInstalled(WebPlist));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled(Wrapper));
        Assert.Equal("releases/0.2.1", sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal("0.2.1", sandbox.Record().Version);
        Assert.Empty(sandbox.System.Actions);

        // The second run does not take the definitions it wrote the first time for the old ones.
        Assert.True(await Maintenance.UpgradeAsync(sandbox.NewRun(), CancellationToken.None, Quick), sandbox.Said);
        Assert.Equal(LoadedAgain, sandbox.System.Actions);
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled($"{Kept}/0.2.1/daemon.plist"));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled($"{Kept}/0.2.1/switchboard"));
        Assert.Contains("<key>Sockets</key>", sandbox.ReadInstalled(DaemonPlist), StringComparison.Ordinal);
    }

    // Removed without a purge, and installed again from a newer folder: what the old release was started with
    // was kept at the removal, so going back to it still puts it back.
    [Fact]
    public async Task What_a_release_is_started_with_is_kept_when_it_is_uninstalled_so_that_it_can_still_be_gone_back_to()
    {
        using var sandbox = await InstalledAsAsync(Layout.OldestUpgradable);
        var before = sandbox.MakeItAsAReleaseFromBeforeLeftIt();

        Assert.True(Maintenance.Uninstall(sandbox.NewRun(), purge: false, Quick), sandbox.Said);
        Assert.False(File.Exists(sandbox.Real(DaemonPlist)));
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled($"{Kept}/0.2.1/daemon.plist"));

        // Removing it a second time keeps what the first kept.
        Assert.True(Maintenance.Uninstall(sandbox.NewRun(), purge: false, Quick), sandbox.Said);
        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled($"{Kept}/0.2.1/daemon.plist"));

        const int Restarted = 91000;
        sandbox.System.ProcessListing = $"{Restarted} mihomo -d .\n";
        sandbox.System.Alive.Add(Restarted);
        sandbox.System.WorkingDirectories[Restarted] = sandbox.EngineHome;
        sandbox.System.Executables[Restarted] = sandbox.EngineBinary;
        sandbox.WriteBundle("0.3.0");
        Assert.True(Stage.Apply(sandbox.NewRun()), sandbox.Said);
        Assert.True(await Cutover.RunAsync(sandbox.NewRun(), false, CancellationToken.None, Quick), sandbox.Said);

        Assert.True(Maintenance.Rollback(sandbox.NewRun(), Quick), sandbox.Said);

        Assert.Equal(before[DaemonPlist], sandbox.ReadInstalled(DaemonPlist));
        Assert.Equal(before[Wrapper], sandbox.ReadInstalled(Wrapper));
    }

    // In doubt, closed: a release's programs are not started on another release's job definitions by guessing
    // that they suit it.
    [Fact]
    public async Task Without_what_the_release_before_was_started_with_it_is_not_gone_back_to()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.System.Delete($"{Kept}/1.0.0");

        Assert.False(Maintenance.Rollback(_sandbox.NewRun(), Quick));

        Assert.Contains($"Nothing is kept of what release 1.0.0 was started with ({Kept}/1.0.0 is not there), so this installer cannot start it as it was started.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("1.1.0", "1.0.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
        Assert.Empty(_sandbox.System.Actions);
    }

    // SECURITY INVARIANT: what is put back becomes a job definition that launchd runs as root's. Only root's
    // own files are kept, and what was kept is looked at again before it is put back.
    [Fact]
    public async Task What_was_kept_and_is_no_longer_roots_own_file_is_not_put_back_as_a_job_definition()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        var inPlace = _sandbox.ReadInstalled(DaemonPlist);
        File.WriteAllText(_sandbox.Real($"{Kept}/1.0.0/web.plist"), "<plist><dict><key>ProgramArguments</key><array><string>/tmp/somebody-elses</string></array></dict></plist>");
        _sandbox.Reown($"{Kept}/1.0.0/web.plist", "work", "staff", 644);

        Assert.False(Maintenance.Rollback(_sandbox.NewRun(), Quick));

        Assert.Contains($"{Kept}/1.0.0/web.plist is not root's own file as it was kept, so nothing is put back from {Kept}/1.0.0.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Release 1.1.0 stays selected, with its own job definitions. Nothing was restarted.", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("somebody-elses", _sandbox.ReadInstalled(WebPlist), StringComparison.Ordinal);
        Assert.Equal(inPlace, _sandbox.ReadInstalled(DaemonPlist));
        Assert.Equal("releases/1.1.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Empty(_sandbox.System.Actions);
    }

    [Fact]
    public async Task A_job_definition_that_is_not_roots_own_file_is_not_kept_and_stops_the_upgrade_before_anything_is_replaced()
    {
        await InstalledAsync();
        _sandbox.Reown(DaemonPlist, "work", "staff", 644);
        _sandbox.WriteBundle("1.1.0");

        Assert.False(Stage.Plan(_sandbox.NewRun()));
        Assert.Contains("BLOCKED What the installed release is started with is kept, so that 'rollback' puts it back with the release", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"{DaemonPlist} is not a file that is root:wheel 644, as the installer writes it, so it is not kept as what a release is started with.", _sandbox.Said, StringComparison.Ordinal);

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));
        Assert.False(Directory.Exists(_sandbox.Real(Kept)));
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Empty(_sandbox.System.Actions);

        // The way that is said: staging the installed release again writes the definition again.
        _sandbox.WriteBundle("1.0.0");
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
    }

    // Like the releases themselves: kept for the one before and for no other, shown before it is deleted, and
    // only what the installer made there is deleted.
    [Fact]
    public async Task What_a_release_was_started_with_is_kept_for_the_release_before_and_deleted_with_the_release_it_belongs_to()
    {
        await InstalledAsync();
        Assert.False(Directory.Exists(_sandbox.Real(Kept)));
        _sandbox.WriteBundle("1.1.0");
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);
        Assert.Equal(["1.0.0"], _sandbox.System.ListDirectory(Kept));

        Directory.CreateDirectory(_sandbox.Real($"{Kept}/notes"));
        File.WriteAllText(_sandbox.Real($"{Kept}/0.9.0"), "a file");
        _sandbox.WriteBundle("1.2.0");

        Assert.True(Stage.Plan(_sandbox.NewRun()), _sandbox.Said);
        Assert.Contains(
            $"  change  What a release was started with is kept for the release before, and for no other\n          delete {Kept}/1.0.0: 'rollback' goes back one release, and to nothing older\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.True(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick), _sandbox.Said);

        Assert.Contains($"Removed {Kept}/1.0.0.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(["0.9.0", "1.1.0", "notes"], _sandbox.System.ListDirectory(Kept));
    }

    [Fact]
    public async Task There_is_nothing_to_upgrade_before_the_takeover()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.WriteBundle("1.1.0");

        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        Assert.Empty(_sandbox.System.Actions);
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
    }

    [Fact]
    public async Task Going_back_selects_the_earlier_release_restarts_the_daemon_and_leaves_the_engine_alone()
    {
        await InstalledAsync();
        _sandbox.WriteBundle("1.1.0");
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();

        Assert.True(Maintenance.Rollback(_sandbox.NewRun()), _sandbox.Said);

        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Equal(("1.0.0", "1.1.0"), (_sandbox.Record().Version, _sandbox.Record().PreviousVersion));
        Assert.Equal([$"restart {DaemonJob}", $"restart {WebJob}"], _sandbox.System.Actions);
        Assert.True(Directory.Exists(_sandbox.Real($"{Prefix}/releases/1.1.0")));
    }

    [Fact]
    public async Task With_no_earlier_release_there_is_nothing_to_go_back_to()
    {
        await InstalledAsync();

        Assert.False(Maintenance.Rollback(_sandbox.NewRun()));

        Assert.Contains("There is no earlier release to go back to.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("releases/1.0.0", _sandbox.System.Stat($"{Prefix}/current").LinkTarget);
        Assert.Empty(_sandbox.System.Actions);
    }

    [Fact]
    public async Task Uninstalling_stops_and_removes_the_jobs_and_keeps_data_and_configuration()
    {
        await InstalledAsync();
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard-2.db"), "tokens and audit trail");

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);

        Assert.Equal([$"bootout {WebJob}", $"bootout {DaemonJob}", $"bootout {EngineJob}"], _sandbox.System.Actions);
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.web.plist")));
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.engine.plist")));
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.daemon.plist")));
        Assert.False(File.Exists(_sandbox.Real("/usr/local/bin/switchboard")));
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/data/switchboard-2.db")));
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));
        Assert.Contains(_sandbox.System.Accounts, account => account == "user:_switchboard");
        Assert.Contains($"Start yours as before, for example: sudo {_sandbox.EngineBinary} -d \"{_sandbox.EngineHome}\"", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public void Uninstalling_what_was_only_staged_says_that_the_running_engine_was_never_touched()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);

        Assert.Contains("The takeover never happened, so the engine you start yourself was not touched.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Contains(Sandbox.OldEngineProcess, _sandbox.System.Alive);
    }

    [Fact]
    public async Task After_uninstalling_installing_again_is_a_fresh_takeover_that_keeps_tokens_and_configuration()
    {
        await InstalledAsync();
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard-2.db"), "tokens and audit trail");
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);

        // The record no longer claims a takeover, and the old comparison point is gone.
        Assert.Null(_sandbox.Record().CutOverAt);
        Assert.Null(_sandbox.Record().EngineTakenOverAt);
        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/state/baseline.json")));
        Assert.False(await Maintenance.UpgradeAsync(_sandbox.NewRun(), CancellationToken.None, Quick));

        // The owner starts the engine by hand again, and later installs once more.
        const int Restarted = 91000;
        _sandbox.System.ProcessListing = $"{Restarted} mihomo -d .\n";
        _sandbox.System.Alive.Add(Restarted);
        _sandbox.System.WorkingDirectories[Restarted] = _sandbox.EngineHome;
        _sandbox.System.Executables[Restarted] = _sandbox.EngineBinary;
        _sandbox.System.Actions.Clear();

        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/state/baseline.json")));
        Assert.True(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick), _sandbox.Said);

        Assert.Equal(
            [$"terminate {Restarted}", $"bootstrap {EngineJob}", $"bootstrap {DaemonJob}", $"bootstrap {WebJob}"],
            _sandbox.System.Actions);
        Assert.NotNull(_sandbox.Record().CutOverAt);
        Assert.Equal("tokens and audit trail", _sandbox.ReadInstalled($"{Prefix}/data/switchboard-2.db"));
    }

    // After the engine has been taken over, the engine that was started by hand is gone even if the rest of the
    // takeover did not finish. Removing the installation must then say that no engine is left running.
    [Fact]
    public async Task Uninstalling_after_a_takeover_that_stopped_halfway_says_that_no_engine_is_running()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.Controller.DaemonIsHealthy = false;
        Assert.False(await Cutover.RunAsync(_sandbox.NewRun(), false, CancellationToken.None, Quick));

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);

        Assert.Contains("No engine is running now. Start yours as before", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.LoadedJobs);
    }

    [Fact]
    public async Task A_purge_removes_what_was_installed_and_both_accounts()
    {
        await InstalledAsync();

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true), _sandbox.Said);

        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
        Assert.False(Directory.Exists(_sandbox.Real("/Library/Logs/SwitchBoard")));
        Assert.Equal("delete account and group _switchboard", _sandbox.System.Actions[^1]);
        Assert.Empty(_sandbox.System.Accounts);

        // The system directories it wrote into are not its own to remove.
        Assert.True(Directory.Exists(_sandbox.Real("/Library/LaunchDaemons")));
        Assert.True(Directory.Exists(_sandbox.Real("/usr/local/bin")));
    }

    // SECURITY INVARIANT: nothing is deleted while a process of either account still runs: the daemon's account
    // owns a directory that root is about to empty, and whoever runs as it could put a link in the way.
    [Theory]
    [InlineData("_switchboard")]
    [InlineData("_switchboard_web")]
    public async Task A_purge_deletes_nothing_while_a_process_of_either_account_still_runs(string account)
    {
        await InstalledAsync();
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard-2.db"), "tokens and audit trail");
        _sandbox.System.ProcessesByAccount[account] = [586, 590];

        Assert.False(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick));

        Assert.Contains($"Something still runs as {account} (process 586, 590). Nothing of an account is deleted while a process of it runs", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Stop what still runs, and run 'uninstall --purge' again.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal("tokens and audit trail", _sandbox.ReadInstalled($"{Prefix}/data/switchboard-2.db"));
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/config/engine/config.yaml")));
        Assert.True(File.Exists(_sandbox.Real("/Library/Logs/SwitchBoard/daemon.log")));
        Assert.DoesNotContain(_sandbox.System.Actions, action => action.StartsWith("delete", StringComparison.Ordinal));
        Assert.Contains("user:_switchboard", _sandbox.System.Accounts);
        Assert.Empty(_sandbox.System.LoadedJobs);

        // Once they have ended, the same command finishes what it left.
        _sandbox.System.ProcessesByAccount.Clear();
        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick), _sandbox.Said);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
        Assert.Empty(_sandbox.System.Accounts);
    }

    // What cannot be seen to have stopped counts as running.
    [Fact]
    public async Task A_purge_that_cannot_see_which_processes_run_deletes_nothing()
    {
        await InstalledAsync();
        _sandbox.System.ProcessesCanBeListed = false;

        Assert.False(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick));

        Assert.Contains("could not be listed. What cannot be seen to have stopped counts as running.", _sandbox.Said, StringComparison.Ordinal);
        Assert.True(Directory.Exists(_sandbox.Real($"{Prefix}/data")));
        Assert.DoesNotContain(_sandbox.System.Actions, action => action.StartsWith("delete", StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: a deletion follows no link and never leaves the directory it was asked to delete.
    [Fact]
    public async Task A_purge_removes_a_link_it_meets_and_never_what_the_link_names()
    {
        await InstalledAsync();
        var outside = Path.Combine(_sandbox.Elsewhere, "somebody-elses");
        Directory.CreateDirectory(Path.Combine(outside, "inner"));
        File.WriteAllText(Path.Combine(outside, "precious"), "not SwitchBoard's");
        File.WriteAllText(Path.Combine(outside, "inner", "precious"), "not SwitchBoard's");

        // In the directory the daemon's account owns: a link to a directory, a link to a file, a link that
        // climbs out by "..", and directories of its own, nested.
        Directory.CreateDirectory(_sandbox.Real($"{Prefix}/data/a/b/c"));
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/a/b/c/file"), "its own");
        Directory.CreateSymbolicLink(_sandbox.Real($"{Prefix}/data/to-a-directory"), outside);
        File.CreateSymbolicLink(_sandbox.Real($"{Prefix}/data/a/to-a-file"), Path.Combine(outside, "precious"));
        Directory.CreateSymbolicLink(_sandbox.Real($"{Prefix}/data/a/b/up-and-out"), "../../../../../../elsewhere/somebody-elses/inner");

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true, Quick), _sandbox.Said);

        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
        Assert.Equal("not SwitchBoard's", File.ReadAllText(Path.Combine(outside, "precious")));
        Assert.Equal("not SwitchBoard's", File.ReadAllText(Path.Combine(outside, "inner", "precious")));
    }

    // The race itself: while root empties a directory, whoever owns it swaps one of its directories for a link
    // to somewhere else, over and over. A deletion that looks at a name and then opens that name is led through
    // the link sooner or later. One that goes by what it has open is not, however the timing falls.
    [Fact]
    public async Task A_link_swapped_in_while_a_directory_is_being_deleted_leads_the_deletion_nowhere()
    {
        var system = new MacSystem(_sandbox.Root);
        var outside = Path.Combine(_sandbox.Elsewhere, "somebody-elses");
        Directory.CreateDirectory(outside);
        for (var file = 0; file < 40; file++)
        {
            File.WriteAllText(Path.Combine(outside, $"precious-{file}"), "not SwitchBoard's");
        }

        for (var round = 0; round < 25; round++)
        {
            var data = _sandbox.Real($"/purge-{round}/data");
            var swapped = Path.Combine(data, "m-swapped");
            Directory.CreateDirectory(swapped);
            foreach (var directory in new[] { "a", "b", "c", "x", "y", "z" })
            {
                Directory.CreateDirectory(Path.Combine(data, directory));
                for (var file = 0; file < 40; file++)
                {
                    File.WriteAllText(Path.Combine(data, directory, $"file-{file}"), "its own");
                }
            }

            // Whoever swaps does only what the owner of the directory could do to it: remove its own empty
            // directory, put a link there, remove the link, and make the directory again. None of the four
            // reaches what the link names.
            using var stop = new CancellationTokenSource();
            var swapping = Task.Run(() =>
            {
                while (!stop.IsCancellationRequested)
                {
                    try
                    {
                        Directory.Delete(swapped);
                        Directory.CreateSymbolicLink(swapped, outside);
                        File.Delete(swapped);
                        Directory.CreateDirectory(swapped);
                    }
                    catch (Exception gone) when (gone is IOException or UnauthorizedAccessException)
                    {
                        // The deletion got there first. The next turn starts from whatever is left.
                    }
                }
            });

            try
            {
                system.Delete($"/purge-{round}/data");
            }
            catch (IOException)
            {
                // A directory that will not hold still may be left, and that is said. It is never followed.
            }
            finally
            {
                await stop.CancelAsync();
                await swapping;
            }

            Assert.Equal(40, Directory.GetFiles(outside).Length);
        }
    }

    [Fact]
    public void What_is_deleted_by_a_name_that_is_a_link_is_the_link()
    {
        var system = new MacSystem(_sandbox.Root);
        var outside = Path.Combine(_sandbox.Elsewhere, "somebody-elses");
        Directory.CreateDirectory(outside);
        File.WriteAllText(Path.Combine(outside, "precious"), "not SwitchBoard's");
        Directory.CreateDirectory(_sandbox.Real("/installed"));
        Directory.CreateSymbolicLink(_sandbox.Real("/installed/data"), outside);

        system.Delete("/installed/data");
        system.Delete("/installed/never-there");

        Assert.Empty(Directory.GetFileSystemEntries(_sandbox.Real("/installed")));
        Assert.True(File.Exists(Path.Combine(outside, "precious")));
    }

    // Each level of a directory that is removed holds one descriptor open, so how deep it may go is a named
    // value. What lies deeper is left, and that is said.
    [Fact]
    public void A_directory_is_removed_no_deeper_than_its_limit_and_what_is_left_is_said()
    {
        var system = new MacSystem(_sandbox.Root);
        Assert.Equal(64, LinkFree.DeepestRemoval);

        var within = string.Concat(Enumerable.Repeat("/d", LinkFree.DeepestRemoval - 1));
        Directory.CreateDirectory(_sandbox.Real("/within" + within));
        File.WriteAllText(_sandbox.Real("/within" + within + "/file"), "at the bottom");
        system.Delete("/within");
        Assert.False(Directory.Exists(_sandbox.Real("/within")));

        Directory.CreateDirectory(_sandbox.Real("/beyond" + within + "/d/d"));
        var refusal = Assert.Throws<IOException>(() => system.Delete("/beyond"));
        Assert.Contains("is more than 64 directories deep and was not removed.", refusal.Message, StringComparison.Ordinal);
    }

    // A rehearsal created no account, and this Mac's processes are not its own to count.
    [Fact]
    public void A_rehearsal_names_no_process_of_the_machine_it_is_run_on()
    {
        Assert.Empty(new MacSystem(_sandbox.Root).ProcessesOf("root"));
    }

    [Fact]
    public void The_processes_of_an_account_are_those_that_carry_its_number_in_either_place()
    {
        const string Listing = """
                1     0     0
              585   310   310
              586   309   309
             7001     0   309
             7002   309     0
             7003 4294967294 4294967294
            """;

        Assert.Equal([586, 7001, 7002], MacSystem.ProcessesWith(Listing, 309));
        Assert.Equal([7003], MacSystem.ProcessesWith(Listing, 4294967294));
        Assert.Empty(MacSystem.ProcessesWith(Listing, 311));

        // A line that cannot be read is a process that was not seen, not one that is gone.
        Assert.Throws<InvalidOperationException>(() => MacSystem.ProcessesWith("586 309 309\n587 ?? 309\n", 311));
    }

    // SECURITY INVARIANT: a purge removes what this installer put there, by name, and nothing else.
    [Fact]
    public async Task A_purge_keeps_whatever_else_is_beneath_the_prefix()
    {
        await InstalledAsync();
        File.WriteAllText(_sandbox.Real($"{Prefix}/somebody-elses-file"), "not SwitchBoard's");
        File.WriteAllText(_sandbox.Real("/Library/Logs/SwitchBoard/another.log"), "not SwitchBoard's");

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: true), _sandbox.Said);

        Assert.Equal(["somebody-elses-file"], _sandbox.System.ListDirectory(Prefix));
        Assert.Equal(["another.log"], _sandbox.System.ListDirectory("/Library/Logs/SwitchBoard"));
        Assert.Contains($"Kept {Prefix}: it holds something SwitchBoard did not put there.", _sandbox.Said, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: a prefix is whatever the command line named. Without SwitchBoard's own record beneath
    // it, nothing there is deleted.
    [Fact]
    public void A_purge_of_a_directory_that_was_never_an_installation_removes_nothing()
    {
        _sandbox.Settings = _sandbox.Settings with { Prefix = "/usr/local" };
        Directory.CreateDirectory(_sandbox.Real("/usr/local/data"));
        File.WriteAllText(_sandbox.Real("/usr/local/data/precious"), "somebody's data");

        Assert.False(Maintenance.Uninstall(_sandbox.NewRun(), purge: true));

        Assert.True(File.Exists(_sandbox.Real("/usr/local/data/precious")));
        Assert.Contains("There is no installation record beneath /usr/local", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain(_sandbox.System.Actions, action => action.StartsWith("delete", StringComparison.Ordinal));
    }

    [Fact]
    public void A_rehearsal_remembers_between_commands_what_it_pretended_to_do()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);

        // Another process, later: nothing but the sandbox carries over.
        var later = new MacSystem(_sandbox.Root);

        Assert.True(later.Stat($"{Prefix}/run/engine").Is(PathKind.Directory, "root", "_switchboard", 750));
        Assert.True(later.Stat($"{Prefix}/releases/1.0.0/cli/switchboard").Is(PathKind.File, "root", "wheel", 755));
        Assert.Null(later.Stat($"{Prefix}/current").Owner);
    }
}
