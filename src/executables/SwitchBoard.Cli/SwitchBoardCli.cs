using System.CommandLine;
using SwitchBoard.Cli.Commands;

namespace SwitchBoard.Cli;

public static class SwitchBoardCli
{
    public static RootCommand CreateRootCommand()
    {
        var dataDirectory = new Option<DirectoryInfo?>("--data-dir")
        {
            Description = "Directory holding SwitchBoard's database. Defaults to SWITCHBOARD_DATA_DIR, then the per-user application data directory.",
            Recursive = true,
        };

        var root = new RootCommand("Operator commands for SwitchBoard. Access is governed by ownership of the data directory.");
        root.Options.Add(dataDirectory);
        root.Subcommands.Add(DatabaseCommands.Create(dataDirectory));
        root.Subcommands.Add(TokenCommands.Create(dataDirectory));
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
}
