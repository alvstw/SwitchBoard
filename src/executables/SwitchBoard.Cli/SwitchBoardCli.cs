using System.CommandLine;
using SwitchBoard.Cli.Commands.Machine.Posture;
using SwitchBoard.Cli.Commands.Network.Recovery;
using SwitchBoard.Cli.Commands.Platform;
using SwitchBoard.Cli.Commands.Platform.Access;
using SwitchBoard.Cli.Commands.Platform.Audit;
using SwitchBoard.Cli.Commands.Platform.Dashboard;
using SwitchBoard.Cli.MacOS;

namespace SwitchBoard.Cli;

public static class SwitchBoardCli
{
    public static RootCommand CreateRootCommand() =>
        CreateRootCommand(new MacOSAccountTrust(), TimeProvider.System, Environment.GetEnvironmentVariable);

    internal static RootCommand CreateRootCommand(IAccountTrust accountTrust, TimeProvider time, Func<string, string?> environment)
    {
        var dataDirectory = new Option<DirectoryInfo?>("--data-dir")
        {
            Description = "Directory holding SwitchBoard's database. Defaults to SWITCHBOARD_DATA_DIR, then the per-user application data directory.",
            Recursive = true,
        };

        var root = new RootCommand("Operator commands for SwitchBoard. Access is governed by ownership of the data directory.");
        root.Options.Add(dataDirectory);

        // A command word says whose it is first, as a route does: the owner, then the feature, then the thing.
        var access = new Command("access", "Who may use SwitchBoard, and what they may do.");
        access.Subcommands.Add(TokenCommands.Create(dataDirectory));

        var platform = new Command("platform", "What every module needs: access, the audit trail, the database, and the dashboard's certificate.");
        platform.Subcommands.Add(access);
        platform.Subcommands.Add(AuditCommands.Create(dataDirectory));
        platform.Subcommands.Add(DatabaseCommands.Create(dataDirectory));
        platform.Subcommands.Add(DashboardCommands.Create(accountTrust, time, environment));

        var recovery = new Command("recovery", "What the network monitor does when it finds a fault.");
        recovery.Subcommands.Add(RecoveryModeCommands.Create(dataDirectory));

        var network = new Command("network", "This Mac's network: the engine, its routing, and the monitor that watches them.");
        network.Subcommands.Add(recovery);

        var machine = new Command("machine", "This Mac itself: whether its own protections are on.");
        machine.Subcommands.Add(PostureCommands.Create(dataDirectory));

        root.Subcommands.Add(platform);
        root.Subcommands.Add(network);
        root.Subcommands.Add(machine);
        return root;
    }

    public static Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default)
    {
        var configuration = new InvocationConfiguration { Output = output, Error = error };
        return CreateRootCommand().Parse(args).InvokeAsync(configuration, cancellationToken);
    }

    /// <summary>The same, with the account's trust settings, the clock, and the environment given: for tests.</summary>
    internal static Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        IAccountTrust accountTrust,
        TimeProvider time,
        Func<string, string?> environment)
    {
        var configuration = new InvocationConfiguration { Output = output, Error = error };
        return CreateRootCommand(accountTrust, time, environment).Parse(args).InvokeAsync(configuration);
    }
}
