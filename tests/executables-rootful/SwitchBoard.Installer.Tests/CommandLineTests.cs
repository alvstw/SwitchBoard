using System.Net;
using System.Net.Sockets;
using SwitchBoard.Installer.Hosting;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// The installer as it is run: its own command line, its own rehearsal mode, nothing substituted. Everything it
/// would do with root's authority is only noted, and the address it asks for a baseline is one where nothing
/// listens, so no engine is involved.
/// </summary>
public sealed class CommandLineTests : IDisposable
{
    private const string Prefix = "/Library/Application Support/SwitchBoard";

    private readonly Sandbox _sandbox;

    public CommandLineTests()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var unused = ((IPEndPoint)listener.LocalEndpoint).Port;

        _sandbox = new Sandbox(configuration: ControllerLockdownTests.Configuration.Replace("127.0.0.1:9090", $"127.0.0.1:{unused}", StringComparison.Ordinal));
    }

    public void Dispose() => _sandbox.Dispose();

    private async Task<(int ExitCode, string Output)> RunAsync(params string[] verb)
    {
        var output = new StringWriter();
        string[] common =
        [
            "--sandbox-root", _sandbox.Root, "--bundle", _sandbox.Bundle,
            "--engine-binary", _sandbox.EngineBinary, "--engine-home", _sandbox.EngineHome,
        ];

        var exitCode = await InstallerCli.RunAsync([.. verb, .. common], output, output);
        return (exitCode, output.ToString());
    }

    [Fact]
    public async Task A_rehearsal_can_be_planned_staged_planned_again_and_removed()
    {
        var plan = await RunAsync("plan");
        Assert.Equal(0, plan.ExitCode);
        Assert.StartsWith($"REHEARSAL beneath {_sandbox.Root}: nothing privileged is done and nothing real is installed.", plan.Output, StringComparison.Ordinal);
        Assert.Contains("change  ", plan.Output, StringComparison.Ordinal);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));

        var stage = await RunAsync("stage");
        Assert.True(stage.ExitCode == 0, stage.Output);
        Assert.Contains("Staged. Nothing that is running was touched. When ready, run 'cutover'.", stage.Output, StringComparison.Ordinal);
        Assert.Contains("No baseline was recorded.", stage.Output, StringComparison.Ordinal);
        Assert.True(File.Exists(_sandbox.Real($"{Prefix}/current/daemon/SwitchBoard.Daemon")));

        // A separate command sees, from the sandbox alone, that there is nothing left to do.
        // Only the baseline is still wanted: nothing answered, so a later run asks again.
        var again = await RunAsync("plan");
        Assert.Equal(0, again.ExitCode);
        Assert.Equal(
            ["  change  The running engine's settings are recorded as the baseline"],
            again.Output.Split('\n').Where(line => line.StartsWith("  change  ", StringComparison.Ordinal)));

        var removed = await RunAsync("uninstall", "--purge");
        Assert.True(removed.ExitCode == 0, removed.Output);
        Assert.False(Directory.Exists(_sandbox.Real(Prefix)));
    }

    // No program of a release needs a .NET runtime on the Mac: each has what it needs of one inside its own file.
    // So the installer has no option that names a runtime, and refuses the one it had; and neither its plan nor
    // its check of an installation looks for one or speaks of one.
    [Fact]
    public async Task The_installer_takes_no_runtime_and_neither_its_plan_nor_its_check_speaks_of_one()
    {
        var refused = await RunAsync("plan", "--dotnet-root", "/usr/local/share/dotnet");
        Assert.NotEqual(0, refused.ExitCode);
        Assert.Contains("--dotnet-root", refused.Output, StringComparison.Ordinal);

        var plan = await RunAsync("plan");
        Assert.True(plan.ExitCode == 0, plan.Output);

        var staged = await RunAsync("stage");
        Assert.True(staged.ExitCode == 0, staged.Output);
        var check = await RunAsync("verify");

        Assert.All(new[] { plan.Output, staged.Output, check.Output }, said =>
        {
            Assert.NotEmpty(said);
            Assert.DoesNotContain("runtime", said, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("dotnet", said, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(".NET", said, StringComparison.Ordinal);
        });
    }

    // The takeover can be rehearsed, so that a release can be seen to do it before anyone does it for real. A
    // rehearsal still starts and stops nothing: it says so, and what it waits for has to be started by whoever
    // runs it. The release verification, which tools/release.cs includes, does that with the file a release
    // ships; here it is asked with nothing staged, which it finds out before it waits for anything.
    [Fact]
    public async Task A_rehearsal_of_the_takeover_says_that_nothing_is_started_and_stops_where_nothing_is_staged()
    {
        var cutover = await RunAsync("cutover", "--accept-without-baseline");

        Assert.Equal(1, cutover.ExitCode);
        Assert.Contains("REHEARSAL beneath", cutover.Output, StringComparison.Ordinal);
        Assert.Contains("In a rehearsal nothing starts the jobs.", cutover.Output, StringComparison.Ordinal);
        Assert.Contains("No engine on this machine is stopped.", cutover.Output, StringComparison.Ordinal);
        Assert.Contains("Nothing is staged. Run 'stage' first.", cutover.Output, StringComparison.Ordinal);
        Assert.DoesNotContain("This needs root.", cutover.Output, StringComparison.Ordinal);
    }

    // What a rehearsal pretends is written beneath the sandbox, so that a later command, and whoever stands in
    // for launchd, can see it: a job is loaded or not, and each load and each restart that was asked for is
    // counted. A load is counted because a job that is unloaded and loaded again at once, which is how launchd
    // is made to take up a changed definition, is loaded before and after: only the number says that its
    // program has to be started again, from the definition as it is then.
    [Fact]
    public void A_rehearsal_writes_down_each_job_it_would_load_and_each_restart_it_would_ask_for()
    {
        var system = new MacSystem(_sandbox.Root);
        string[] Facts() => [.. File.ReadAllLines(Path.Combine(_sandbox.Root, ".switchboard-rehearsal")).Where(line => line.StartsWith("fact\t", StringComparison.Ordinal)).Select(line => line[5..])];

        system.BootstrapJob("/Library/LaunchDaemons/local.switchboard.daemon.plist");
        system.RestartJob("local.switchboard.daemon");
        system.RestartJob("local.switchboard.daemon");
        Assert.Equal(
            ["job:local.switchboard.daemon", "load:local.switchboard.daemon#1", "restart:local.switchboard.daemon#1", "restart:local.switchboard.daemon#2"],
            Facts());

        // A rehearsal cannot tell whether a process runs, so it stops none.
        Assert.False(system.ProcessIsRunning(Environment.ProcessId));

        var later = new MacSystem(_sandbox.Root);
        later.BootOutJob("local.switchboard.daemon");
        Assert.DoesNotContain("job:local.switchboard.daemon", Facts());

        later.BootstrapJob("/Library/LaunchDaemons/local.switchboard.daemon.plist");
        Assert.Contains("job:local.switchboard.daemon", Facts());
        Assert.Contains("load:local.switchboard.daemon#2", Facts());
    }

    [Fact]
    public async Task Settings_given_on_the_command_line_reach_what_is_installed()
    {
        var stage = await RunAsync("stage", "--prefix", "/opt/sb", "--label-prefix", "dev.example.sb", "--service-account", "_sbtest", "--web-account", "_sbtest_web", "--api-port", "7001", "--engine-ui-port", "7002", "--web-port", "7003");

        Assert.True(stage.ExitCode == 0, stage.Output);
        var daemon = File.ReadAllText(_sandbox.Real("/Library/LaunchDaemons/dev.example.sb.daemon.plist"));
        Assert.Contains("<string>_sbtest</string>", daemon, StringComparison.Ordinal);
        Assert.Contains("<string>/opt/sb/current/daemon/SwitchBoard.Daemon</string>", daemon, StringComparison.Ordinal);
        Assert.Contains("<string>7001</string>", daemon, StringComparison.Ordinal);
        Assert.Contains("<string>7002</string>", daemon, StringComparison.Ordinal);
        Assert.True(File.Exists(_sandbox.Real("/opt/sb/config/engine/config.yaml")));

        var web = File.ReadAllText(_sandbox.Real("/Library/LaunchDaemons/dev.example.sb.web.plist"));
        Assert.Contains("<string>_sbtest_web</string>", web, StringComparison.Ordinal);
        Assert.Contains("<string>7003</string>", web, StringComparison.Ordinal);
        Assert.Contains("<string>7001</string>", web, StringComparison.Ordinal);
        Assert.Contains("<string>/opt/sb/current/dashboard</string>", web, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_plan_that_is_blocked_says_so_with_its_exit_code()
    {
        File.WriteAllText(Path.Combine(_sandbox.Bundle, "cli", "switchboard"), "tampered");

        var plan = await RunAsync("plan");

        Assert.Equal(1, plan.ExitCode);
        Assert.Contains("BLOCKED The release is exactly what its manifest says", plan.Output, StringComparison.Ordinal);
    }
}
