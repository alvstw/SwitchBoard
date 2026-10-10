using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Operations;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The takeover is the only part of an installation that interrupts the network. Every way it can go wrong must
/// end with an engine running again, and it is accepted only on what the machine shows afterwards.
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

    private string RestartOfOldEngine => $"start {_sandbox.EngineBinary} -d {_sandbox.EngineHome} in {_sandbox.EngineHome}";

    private void Staged()
    {
        Assert.True(Stage.Apply(_sandbox.NewRun()), _sandbox.Said);
        _sandbox.System.Actions.Clear();
        _sandbox.Controller.Asked.Clear();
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
        Assert.Contains("Open the dashboard at: http://127.0.0.1:7781", _sandbox.Said, StringComparison.Ordinal);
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
    }

    [Fact]
    public async Task What_the_old_engine_remembered_is_taken_over_as_it_was_when_it_stopped()
    {
        Staged();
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
    public async Task When_launchd_refuses_the_engine_job_the_old_engine_is_started_again()
    {
        Staged();
        _sandbox.System.RefusedJobs.Add(EngineJob);

        Assert.False(await TakeOver());

        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob} (refused)", RestartOfOldEngine], _sandbox.System.Actions);
        Assert.Contains("launchd refused the engine job: Bootstrap failed: 5: Input/output error", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_installed_engine_that_never_answers_is_stopped_and_the_old_one_started_again()
    {
        Staged();
        _sandbox.Controller.InstalledEngine = null;

        Assert.False(await TakeOver());

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}", RestartOfOldEngine],
            _sandbox.System.Actions);
        Assert.Empty(_sandbox.System.LoadedJobs);
        Assert.Contains("The installed engine did not answer on its socket.", _sandbox.Said, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_installed_engine_that_reports_different_settings_is_rolled_back_and_the_difference_named()
    {
        Staged();
        _sandbox.Controller.InstalledEngine = Sandbox.Report(Sandbox.EngineReport.Replace("\"allow-lan\":true", "\"allow-lan\":false", StringComparison.Ordinal));

        Assert.False(await TakeOver());

        Assert.Contains("allow-lan: true -> false", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}", RestartOfOldEngine], _sandbox.System.Actions);
        Assert.Null(_sandbox.Record().CutOverAt);
        Assert.Null(_sandbox.Record().EngineTakenOverAt);
    }

    [Fact]
    public async Task An_installed_engine_whose_proxy_port_takes_no_connections_is_rolled_back()
    {
        Staged();
        _sandbox.Controller.ProxyPortIsOpen = false;

        Assert.False(await TakeOver());

        Assert.Contains("does not accept connections on its proxy port 7890", _sandbox.Said, StringComparison.Ordinal);
        Assert.Equal(RestartOfOldEngine, _sandbox.System.Actions[^1]);
        Assert.DoesNotContain($"bootstrap {DaemonJob}", _sandbox.System.Actions);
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
        Assert.Equal([$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootout {EngineJob}", RestartOfOldEngine], _sandbox.System.Actions);
        Assert.DoesNotContain("health 7780", _sandbox.Controller.Asked);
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

        // The takeover is not complete, but the engine that runs is SwitchBoard's now, and the record says so.
        Assert.Null(_sandbox.Record().CutOverAt);
        Assert.NotNull(_sandbox.Record().EngineTakenOverAt);
    }

    [Fact]
    public async Task A_web_gateway_that_does_not_serve_the_dashboard_is_stopped_again_and_everything_else_keeps_running()
    {
        Staged();
        _sandbox.Controller.DashboardIsServed = false;

        Assert.False(await TakeOver());

        Assert.Equal(
            [$"terminate {Sandbox.OldEngineProcess}", $"bootstrap {EngineJob}", $"bootstrap {DaemonJob}", $"bootstrap {WebJob}", $"bootout {WebJob}"],
            _sandbox.System.Actions);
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
        Assert.DoesNotContain(RestartOfOldEngine, _sandbox.System.Actions);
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
