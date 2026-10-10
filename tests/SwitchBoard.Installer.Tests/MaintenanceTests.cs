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
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard.db"), "tokens and audit trail");

        Assert.True(Maintenance.Uninstall(_sandbox.NewRun(), purge: false), _sandbox.Said);

        Assert.Equal([$"bootout {WebJob}", $"bootout {DaemonJob}", $"bootout {EngineJob}"], _sandbox.System.Actions);
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.web.plist")));
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.engine.plist")));
        Assert.False(File.Exists(_sandbox.Real("/Library/LaunchDaemons/local.switchboard.daemon.plist")));
        Assert.False(File.Exists(_sandbox.Real("/usr/local/bin/switchboard")));
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/data/switchboard.db")));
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
        File.WriteAllText(_sandbox.Real($"{Prefix}/data/switchboard.db"), "tokens and audit trail");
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
        Assert.Equal("tokens and audit trail", _sandbox.ReadInstalled($"{Prefix}/data/switchboard.db"));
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
