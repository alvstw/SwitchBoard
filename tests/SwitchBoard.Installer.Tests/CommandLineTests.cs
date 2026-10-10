using System.Net;
using System.Net.Sockets;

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
            "--sandbox-root", _sandbox.Root, "--bundle", _sandbox.Bundle, "--dotnet-root", _sandbox.DotnetRoot,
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

    [Fact]
    public async Task A_rehearsal_cannot_take_over_the_engine()
    {
        Assert.Equal(0, (await RunAsync("stage")).ExitCode);

        var cutover = await RunAsync("cutover", "--accept-without-baseline");

        Assert.Equal(1, cutover.ExitCode);
        Assert.Contains("A rehearsal cannot take over the engine.", cutover.Output, StringComparison.Ordinal);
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
