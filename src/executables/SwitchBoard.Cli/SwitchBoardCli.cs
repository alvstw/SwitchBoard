using System.CommandLine;
using System.CommandLine.Help;
using SwitchBoard.Cli.Commands.Machine.Posture;
using SwitchBoard.Cli.Commands.Network.Recovery;
using SwitchBoard.Cli.Commands.Platform.Access;
using SwitchBoard.Cli.Commands.Platform.Audit;
using SwitchBoard.Cli.Commands.Platform.Dashboard;
using SwitchBoard.Cli.MacOS;
using SwitchBoard.Output;

namespace SwitchBoard.Cli;

public static class SwitchBoardCli
{
    public static RootCommand CreateRootCommand() =>
        CreateRootCommand(new MacOSAccountTrust(), TimeProvider.System, Environment.GetEnvironmentVariable);

    internal static RootCommand CreateRootCommand(IAccountTrust accountTrust, TimeProvider time, Func<string, string?> environment)
    {
        var startup = CliStartupEnvironment.Read(environment);
        return CreateRootCommand(accountTrust, time, environment, startup.IsSuccess ? startup.Value : CliStartup.NoStore);
    }

    private static RootCommand CreateRootCommand(IAccountTrust accountTrust, TimeProvider time, Func<string, string?> environment, CliStartup startup)
    {
        var dataDirectory = new Option<DirectoryInfo?>("--data-dir")
        {
            Description = "Directory holding SwitchBoard's database. Defaults to SWITCHBOARD_DATA_DIR, then the per-user application data directory.",
            Recursive = true,
            Hidden = startup != CliStartup.Source,
        };

        var root = new RootCommand("SwitchBoard's command. On an installed Mac, a word that reads or changes what SwitchBoard keeps asks for an administrator's password.");
        root.Options.Add(dataDirectory);

        // A command word says whose it is first, as a route does: the owner, then the feature, then the thing.
        var access = new Command("access", "Who may use SwitchBoard, and what they may do.");
        access.Subcommands.Add(TokenCommands.Create(dataDirectory));

        var platform = new Command("platform", "Access, the audit trail, and the dashboard's certificate.");
        platform.Subcommands.Add(access);
        platform.Subcommands.Add(AuditCommands.Create(dataDirectory));
        platform.Subcommands.Add(DashboardCommands.Create(accountTrust, time, environment));

        var recovery = new Command("recovery", "What the network monitor does when it finds a fault.");
        recovery.Subcommands.Add(RecoveryModeCommands.Create(dataDirectory));

        var network = new Command("network", "This Mac's network.");
        network.Subcommands.Add(recovery);

        var machine = new Command("machine", "This Mac itself: whether its own protections are on.");
        machine.Subcommands.Add(PostureCommands.Create(dataDirectory, startup != CliStartup.NoStore));

        root.Subcommands.Add(platform);
        root.Subcommands.Add(network);
        root.Subcommands.Add(machine);
        return root;
    }

    public static Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        CancellationToken cancellationToken = default) =>
        RunAsync(args, output, error, new MacOSAccountTrust(), TimeProvider.System, Environment.GetEnvironmentVariable, cancellationToken);

    /// <summary>The same, with the account's trust settings, the clock, and the environment given: for tests.</summary>
    internal static Task<int> RunAsync(
        string[] args,
        TextWriter output,
        TextWriter error,
        IAccountTrust accountTrust,
        TimeProvider time,
        Func<string, string?> environment,
        CancellationToken cancellationToken = default)
    {
        Task<int> Refused(string message)
        {
            CliOutput.For(error).Error(message);
            return Task.FromResult(CliHost.Refused);
        }

        if (!CliStartupEnvironment.Read(environment).TryGetValue(out var startup, out var refusal))
        {
            return Refused(refusal.Message);
        }

        var root = CreateRootCommand(accountTrust, time, environment, startup);
        // SECURITY INVARIANT: @ begins an ordinary word in every startup state. Parsing never opens a
        // caller-selected response file, including before help or a refusal can take precedence.
        var parser = new ParserConfiguration { ResponseFileTokenReplacer = null };
        var parsed = root.Parse(args.Length == 0 ? ["--help"] : args, parser);
        var dataDirectory = root.Options.Single(option => option.Name == "--data-dir");

        // SECURITY INVARIANT: an installed command has one store. Nothing supplied by the caller can replace
        // the wrapper's fixed location, even on a request for help; hiding the option alone would still take it.
        var suppliedDataDirectory = parsed.GetResult(dataDirectory) is { Implicit: false };
        if (startup == CliStartup.InstalledStore && suppliedDataDirectory)
        {
            return Refused("--data-dir is not available on an installed Mac. Use the installed store.");
        }

        // SECURITY INVARIANT: help never acts, even when an option would consume its alias as a value. The
        // wrapper sends every exact help word before the first terminator here as the caller, so the program
        // gives it the same meaning before invoking anything. Only the selected word's help is parsed again, without values.
        if (args.TakeWhile(word => word != "--").Any(word => word is "--help" or "-h" or "-?"))
        {
            parsed = root.Parse([.. Words(parsed.CommandResult.Command), "--help"], parser);
        }

        if (startup == CliStartup.NoStore && parsed.Action is not HelpAction && suppliedDataDirectory)
        {
            return Refused("--data-dir is not available on an installed Mac. Use the installed store.");
        }

        // SECURITY INVARIANT: caller startup is an allowlist independent of the wrapper's. A word added to
        // the CLI gets no store here by default, even if the wrapper mistakenly sends it as the caller.
        // Unknown words with no action are the parser's to refuse, in every startup state.
        if (startup == CliStartup.NoStore
            && parsed.Action is not HelpAction
            && (parsed.UnmatchedTokens.Count == 0 || parsed.CommandResult.Command.Action is not null)
            && !(args.Length == 1 && args[0] == "--version")
            && !IsCallerWord(parsed.CommandResult.Command))
        {
            return Refused("This word needs the installed store. Run it through the installed switchboard command.");
        }

        var configuration = new InvocationConfiguration { Output = output, Error = error };
        return parsed.InvokeAsync(configuration, cancellationToken);
    }

    private static bool IsCallerWord(Command command) => Words(command) is
        ["machine", "posture", "show"] or ["platform", "dashboard", "show" or "trust" or "untrust"];

    private static string[] Words(Command command)
    {
        var words = new List<string>();
        while (command is not RootCommand)
        {
            words.Add(command.Name);
            command = command.Parents.OfType<Command>().Single();
        }

        words.Reverse();
        return [.. words];
    }
}
