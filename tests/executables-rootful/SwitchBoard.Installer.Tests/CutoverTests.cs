using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The takeover is the only part of an installation that interrupts the network. It is accepted only on what
/// the machine shows afterwards. Until then, every way it can go wrong ends with the installed engine stopped,
/// nothing started in its place, and the administrator told what state the Mac is in and how to start the
/// engine that ran before; after that, the installed engine keeps running.
/// </summary>
public sealed class CutoverTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";
    private const string EngineJob = "local.switchboard.engine";
    private const string DaemonJob = "local.switchboard.daemon";
    private const string WebJob = "local.switchboard.web";

    private static readonly CutoverPatience Quick = new(TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(150), TimeSpan.FromMilliseconds(10));

    private readonly Sandbox _sandbox = new();

    public void Dispose() => _sandbox.Dispose();

    private void Staged()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.System.Ran.Clear();
        _sandbox.Controller.Asked.Clear();
    }

    // SECURITY INVARIANT: a failed takeover never has root run a program from where it was found. Going back
    // starts nothing, and says what state the Mac is in and how the administrator starts the old engine again.
    private void AssertNothingWasStartedAndTheStateIsSaid()
    {
        // Everything the installer ran is a tool of the system that only reports: nothing of the old engine's,
        // and no program that keeps running.
        Assert.All(_sandbox.System.Ran, program => Assert.Contains(program, new[] { "/bin/ps", "/usr/sbin/lsof" }));
        Assert.DoesNotContain(_sandbox.System.Actions, action => action.Contains(_sandbox.EngineBinary, StringComparison.Ordinal));
        Assert.Empty(_sandbox.System.LoadedJobs);
        Assert.DoesNotContain(Sandbox.OldEngineProcess, _sandbox.System.Alive);

        Assert.Contains("The takeover was undone. This Mac is now in this state:", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("  No engine is running. The installed engine's job is unloaded, and nothing was started in its place.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"  The engine that was started by hand was stopped (process {Sandbox.OldEngineProcess}) and has not been started again.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("  The daemon and the web gateway are not running.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"start your engine as before, for example: sudo {_sandbox.EngineBinary} -d \"{_sandbox.EngineHome}\"", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("The installer does not start it: root runs the engine only as its own copy, never from a file another account can write.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Null(_sandbox.Record().EngineTakenOverAt);
        Assert.Null(_sandbox.Record().CutOverAt);
    }

    private Task<bool> TakeOver(bool acceptWithoutBaseline = false) =>
        Cutover.RunAsync(_sandbox.NewRun(), acceptWithoutBaseline, CancellationToken.None, Quick);

    [Fact]
    public async Task Without_a_staged_installation_nothing_is_touched()
    {
        Assert.False(await TakeOver());

        Assert.Contains("Nothing is staged. Run 'stage' first.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
    }

    [Fact]
    public async Task The_old_engine_is_stopped_the_installed_one_started_then_the_daemon_then_the_web_gateway()
    {
        Staged();

        Assert.True(await TakeOver(), _sandbox.Said);

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootstrap {DaemonJob}", $"bootstrap {WebJob}"],
            _sandbox.System.Actions);
        Assert.Contains("The takeover is complete. All three jobs start at boot from now on.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Open the dashboard at: https://switchboard.localhost:7781", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("A browser accepts it once the account that opens it has run, as itself and without sudo: switchboard platform dashboard trust", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(_sandbox.Time.GetUtcNow(), _sandbox.Record().CutOverAt);
        Assert.Equal(_sandbox.Time.GetUtcNow(), _sandbox.Record().EngineTakenOverAt);
    }

    [Fact]
    public async Task The_takeover_is_accepted_on_what_the_machine_shows_in_this_order()
    {
        Staged();

        Assert.True(await TakeOver(), _sandbox.Said);

        Assert.Equal(
            [
                $"configs on {_sandbox.Real($"{Prefix}/run/engine/mihomo.sock")}",
                "connect 7890",
                "probe 127.0.0.1:9090",
                "health 7780",
                "dashboard 7781",
            ],
            _sandbox.Controller.Asked);
        Assert.Contains("The installed engine reports the same settings as the old one.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing answers at 127.0.0.1:9090 any more.", _sandbox.Said, StringComparison.Ordinal);

        // SECURITY INVARIANT: the daemon and the web gateway are each accepted by the key of the certificate
        // that was made for them at staging, each by its own.
        Assert.Equal(
            [("daemon", _sandbox.InstalledPin($"{Prefix}/identity/daemon.crt")!.Value), ("dashboard", _sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt")!.Value)],
            _sandbox.Controller.BoundTo);
        Assert.NotEqual(_sandbox.Controller.BoundTo[0].Pin, _sandbox.Controller.BoundTo[1].Pin);
    }

    // SECURITY INVARIANT: a process that merely took the daemon's port does not count as the daemon. It can
    // answer anything and present any key but the one that was made here, and the takeover is not accepted on
    // it: the job is stopped again, and what was seen is said.
    [Fact]
    public async Task Something_else_that_answers_on_the_daemons_port_is_not_taken_for_the_daemon()
    {
        Staged();
        using var somebodyElses = TransportIdentity.Make(CertificateScope.Daemon, _sandbox.Time.Now).Certificate();
        var squatter = ServerPin.Of(somebodyElses);
        _sandbox.System.Started = label =>
        {
            if (label == DaemonJob)
            {
                _sandbox.Controller.DaemonPresents = squatter;
            }
        };

        Assert.False(await TakeOver());

        Assert.Equal($"bootout {DaemonJob}", _sandbox.System.Actions[^1]);
        Assert.Equal([EngineJob], _sandbox.System.LoadedJobs);
        Assert.Contains($"  What it saw last: what answers on port 7780 presented another key, {squatter}.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains($"accepted only from the key of {Prefix}/identity/daemon.crt, {_sandbox.InstalledPin($"{Prefix}/identity/daemon.crt")}.", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("dashboard 7781", _sandbox.Controller.Asked);
        Assert.Null(_sandbox.Record().CutOverAt);
    }

    // Without the certificate there is nothing to bind to, and then nothing counts as the service.
    [Fact]
    public async Task Without_its_certificate_nothing_is_taken_for_the_daemon()
    {
        Staged();
        File.Delete(_sandbox.Real($"{Prefix}/identity/daemon.crt"));

        Assert.False(await TakeOver());

        Assert.Contains($"  What it saw last: there is no certificate at {Prefix}/identity/daemon.crt to bind to, so nothing can be told to be the daemon.", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("health 7780", _sandbox.Controller.Asked);
        Assert.Null(_sandbox.Record().CutOverAt);
    }

    [Fact]
    public async Task What_the_old_engine_remembered_is_taken_over_as_it_was_when_it_stopped()
    {
        Staged();
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "cache.db"), "selections-when-stopped");

        Assert.True(await TakeOver(), _sandbox.Said);

        Assert.Equal("selections-when-stopped", _sandbox.ReadInstalled($"{Prefix}/engine-home/cache.db"));
    }

    // On a real machine the engine holds its memory while the installation is staged, so the takeover is the
    // first time it can be copied at all.
    [Fact]
    public async Task What_the_old_engine_held_while_staging_is_taken_over_once_it_has_stopped()
    {
        using (new FileStream(Path.Combine(_sandbox.EngineHome, "cache.db"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Staged();
        }

        Assert.False(File.Exists(_sandbox.Real($"{Prefix}/engine-home/cache.db")));
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "cache.db"), "selections-when-stopped");

        Assert.True(await TakeOver(), _sandbox.Said);

        Assert.Equal("selections-when-stopped", _sandbox.ReadInstalled($"{Prefix}/engine-home/cache.db"));
    }

    [Fact]
    public async Task An_old_engine_that_does_not_stop_leaves_everything_as_it_was()
    {
        Staged();
        _sandbox.System.ProcessesObey = false;

        Assert.False(await TakeOver());

        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}"], _sandbox.System.Actions);
        Assert.Empty(_sandbox.System.LoadedJobs);
        Assert.Contains("The old engine did not stop.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Null(_sandbox.Record().CutOverAt);
    }

    [Fact]
    public async Task When_launchd_refuses_the_engine_job_nothing_is_started_and_the_state_is_said()
    {
        Staged();
        _sandbox.System.RefusedJobs.Add(EngineJob);

        Assert.False(await TakeOver());

        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob} (refused)"], _sandbox.System.Actions);
        Assert.Contains("launchd refused the engine job: Bootstrap failed: 5: Input/output error", _sandbox.Said, StringComparison.Ordinal);
        AssertNothingWasStartedAndTheStateIsSaid();
    }

    [Fact]
    public async Task An_installed_engine_that_never_answers_is_stopped_and_nothing_is_started_in_its_place()
    {
        Staged();
        _sandbox.Controller.InstalledEngine = null;

        Assert.False(await TakeOver());

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}"],
            _sandbox.System.Actions);
        Assert.Contains("The installed engine did not answer on its socket.", _sandbox.Said, StringComparison.Ordinal);
        AssertNothingWasStartedAndTheStateIsSaid();
    }

    // What is said is what is seen. A job that will not unload is said to be loaded still, with what unloads it.
    [Fact]
    public async Task A_takeover_undone_on_a_second_run_says_what_is_still_loaded_from_the_first()
    {
        Staged();
        _sandbox.Controller.DaemonIsHealthy = false;
        Assert.False(await TakeOver());
        _sandbox.System.LoadedJobs.Add(DaemonJob);
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.InstalledEngine = null;

        Assert.False(await TakeOver());

        Assert.Equal([$"bootout {EngineJob}"], _sandbox.System.Actions);
        Assert.Contains("  No engine is running. The installed engine's job is unloaded, and nothing was started in its place.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("  Still loaded from an earlier run, and without an engine to talk to: the daemon.", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain("was started by hand was stopped", _sandbox.Said, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the job runs the copy of the engine that staging made and hashed, and nothing else.
    [Fact]
    public async Task An_engine_binary_that_was_changed_after_staging_stops_the_takeover_before_anything_is_touched()
    {
        Staged();
        File.AppendAllText(_sandbox.Real($"{Prefix}/engine/current/mihomo"), "# changed after it was staged\n");

        Assert.False(await TakeOver());

        Assert.Contains("is not the engine binary that was staged", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Root does not run a file it did not hash.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Contains(Sandbox.OldEngineProcess, _sandbox.System.Alive);
    }

    [Fact]
    public async Task An_installed_engine_that_reports_different_settings_is_rolled_back_and_the_difference_named()
    {
        Staged();
        _sandbox.Controller.InstalledEngine = Sandbox.Report(Sandbox.EngineReport.Replace("\"allow-lan\":true", "\"allow-lan\":false", StringComparison.Ordinal));

        Assert.False(await TakeOver());

        Assert.Contains("allow-lan: true -> false", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}"], _sandbox.System.Actions);
        AssertNothingWasStartedAndTheStateIsSaid();
    }

    [Fact]
    public async Task An_installed_engine_whose_proxy_port_takes_no_connections_is_rolled_back()
    {
        Staged();
        _sandbox.Controller.ProxyPortIsOpen = false;

        Assert.False(await TakeOver());

        Assert.Contains("does not accept connections on its proxy port 7890", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal($"bootout {EngineJob}", _sandbox.System.Actions[^1]);
        Assert.DoesNotContain($"bootstrap {DaemonJob}", _sandbox.System.Actions);
        AssertNothingWasStartedAndTheStateIsSaid();
    }

    // SECURITY INVARIANT: the takeover is not accepted on the strength of having edited a file. If anything
    // still answers as a controller where the old one listened, with or without a secret, it is undone.
    [Theory]
    [InlineData(ControllerAnswer.Open)]
    [InlineData(ControllerAnswer.DemandsSecret)]
    public async Task A_controller_that_still_answers_at_the_old_address_undoes_the_takeover(ControllerAnswer answer)
    {
        Staged();
        _sandbox.Controller.FormerAddress = answer;

        Assert.False(await TakeOver());

        Assert.Contains("A controller still answers at 127.0.0.1:9090. The engine's controller is not closed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}"], _sandbox.System.Actions);
        Assert.DoesNotContain("health 7780", _sandbox.Controller.Asked);
        AssertNothingWasStartedAndTheStateIsSaid();
    }

    // SECURITY INVARIANT: the engine is never started on a configuration that opens a controller of its own.
    [Fact]
    public async Task A_configuration_reopened_after_staging_stops_the_takeover_before_anything_is_touched()
    {
        Staged();
        File.AppendAllText(_sandbox.Real($"{Prefix}/config/engine/config.yaml"), "secret: \"\"\nexternal-controller: 127.0.0.1:9090\n");

        Assert.False(await TakeOver());

        Assert.Contains("is missing or opens a controller of its own. Nothing was changed.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);
        Assert.Contains(Sandbox.OldEngineProcess, _sandbox.System.Alive);
    }

    [Fact]
    public async Task A_daemon_that_does_not_come_up_is_stopped_again_and_the_installed_engine_keeps_running()
    {
        Staged();
        _sandbox.Controller.DaemonIsHealthy = false;

        Assert.False(await TakeOver());

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootstrap {DaemonJob}", $"bootout {DaemonJob}"],
            _sandbox.System.Actions);
        Assert.Equal([EngineJob], _sandbox.System.LoadedJobs);
        Assert.Contains("The installed engine keeps running; the network is unaffected.", _sandbox.Said, StringComparison.Ordinal);

        // Nobody has yet seen these programs come up under launchd, so a program that does not is said with
        // what the installer saw: the check, the key it held the answer to, and the last of what the program said.
        Assert.Contains(
            "The daemon did not answer on port 7780 and was stopped again. See /Library/Logs/SwitchBoard/daemon.log.\n"
            + $"  The check: GET https://127.0.0.1:7780/health, accepted only from the key of {Prefix}/identity/daemon.crt, {_sandbox.InstalledPin($"{Prefix}/identity/daemon.crt")}.\n"
            + "  What it saw last: nothing accepts a connection on port 7780.\n"
            + "  /Library/Logs/SwitchBoard/daemon.log, which takes what the daemon says before it can log, is empty.\n"
            + "  The daemon's own log is in /Library/Logs/SwitchBoard/daemon.\n",
            _sandbox.Said,
            StringComparison.Ordinal);

        // The takeover is not complete, but the engine that runs is SwitchBoard's now, and the record says so.
        Assert.Null(_sandbox.Record().CutOverAt);
        Assert.NotNull(_sandbox.Record().EngineTakenOverAt);
    }

    [Fact]
    public async Task A_web_gateway_that_does_not_serve_the_dashboard_is_stopped_again_and_everything_else_keeps_running()
    {
        Staged();
        _sandbox.Controller.DashboardIsServed = false;
        File.WriteAllText(_sandbox.Real("/Library/Logs/SwitchBoard/web.log"), "The key at '/x/dashboard.key' can be read by others, or written by its group. It is not served with.\n");

        Assert.False(await TakeOver());

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootstrap {DaemonJob}", $"bootstrap {WebJob}", $"bootout {WebJob}"],
            _sandbox.System.Actions);
        Assert.Contains(
            $"  The check: GET https://switchboard.localhost:7781/ and /health, asked of 127.0.0.1:7781, accepted only from the key of {Prefix}/identity/dashboard.crt, {_sandbox.InstalledPin($"{Prefix}/identity/dashboard.crt")}.\n"
            + "  What it saw last: nothing accepts a connection on port 7781.\n"
            + "  The last of /Library/Logs/SwitchBoard/web.log, which takes what the web gateway says before it can log:\n"
            + "    The key at '/x/dashboard.key' can be read by others, or written by its group. It is not served with.\n"
            + "  The web gateway's own log is in /Library/Logs/SwitchBoard/web.\n",
            _sandbox.Said,
            StringComparison.Ordinal);
        Assert.Equal([EngineJob, DaemonJob], _sandbox.System.LoadedJobs.Order(StringComparer.Ordinal).Reverse());
        Assert.Contains("The engine and the daemon keep running; only the dashboard is missing.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Null(_sandbox.Record().CutOverAt);

        _sandbox.System.Actions.Clear();
        _sandbox.Controller.DashboardIsServed = true;
        Assert.True(await TakeOver(), _sandbox.Said);
        Assert.Equal([$"bootstrap {WebJob}"], _sandbox.System.Actions);
    }

    [Fact]
    public async Task A_takeover_that_stopped_at_the_daemon_is_finished_by_running_it_again()
    {
        Staged();
        _sandbox.Controller.DaemonIsHealthy = false;
        Assert.False(await TakeOver());
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.DaemonIsHealthy = true;

        Assert.True(await TakeOver(), _sandbox.Said);

        // The engine that is already installed and running is neither stopped nor started again.
        Assert.Equal([$"bootstrap {DaemonJob}", $"bootstrap {WebJob}"], _sandbox.System.Actions);
        Assert.NotNull(_sandbox.Record().CutOverAt);
    }

    [Fact]
    public async Task When_launchd_refuses_the_daemon_job_the_installed_engine_keeps_running()
    {
        Staged();
        _sandbox.System.RefusedJobs.Add(DaemonJob);

        Assert.False(await TakeOver());

        Assert.Equal([EngineJob], _sandbox.System.LoadedJobs);
        Assert.DoesNotContain("The takeover was undone.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_baseline_the_takeover_waits_for_an_explicit_decision()
    {
        _sandbox.Controller.OldEngine = null;
        Staged();

        Assert.False(await TakeOver());

        Assert.Contains("Pass --accept-without-baseline to take over anyway.", _sandbox.Said, StringComparison.Ordinal);
        Assert.Empty(_sandbox.System.Actions);

        Assert.True(await TakeOver(acceptWithoutBaseline: true), _sandbox.Said);
        Assert.DoesNotContain("reports the same settings", _sandbox.Said, StringComparison.Ordinal);
        Assert.NotNull(_sandbox.Record().CutOverAt);
    }

    [Fact]
    public async Task A_configuration_that_never_opened_a_controller_is_said_to_have_had_no_address_to_check()
    {
        File.WriteAllText(Path.Combine(_sandbox.EngineHome, "config.yaml"), "mixed-port: 7890\nmode: rule\n");
        Staged();

        Assert.True(await TakeOver(acceptWithoutBaseline: true), _sandbox.Said);

        Assert.Contains("opened no TCP controller, so there was no former address to check", _sandbox.Said, StringComparison.Ordinal);
        Assert.DoesNotContain(_sandbox.Controller.Asked, asked => asked.StartsWith("probe", StringComparison.Ordinal));
    }
}
