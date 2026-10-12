using System.CommandLine;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Messaging;

namespace SwitchBoard.Cli.Commands.Network.Recovery;

internal static class RecoveryModeCommands
{
    public static Command Create(Option<DirectoryInfo?> dataDirectory)
    {
        var mode = new Command("mode", "Show or set the recovery mode.");
        mode.Subcommands.Add(CreateShow(dataDirectory));
        mode.Subcommands.Add(CreateSet(dataDirectory));
        return mode;
    }

    private static Command CreateShow(Option<DirectoryInfo?> dataDirectory)
    {
        var show = new Command("show", "Show the recovery mode.");
        show.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new GetRecoveryMode(), ct)
                .Tap(stored => Show(output, stored))
                .ToUnitResult(),
            cancellationToken));

        return show;
    }

    private static Command CreateSet(Option<DirectoryInfo?> dataDirectory)
    {
        var mode = new Argument<RecoveryMode>("mode")
        {
            Description = "Off: the monitor asks nothing. Watch: it asks, records what it would do, and does none of it.",
        };

        // Only the modes there are, by name; a number or combined enum text is not accepted.
        mode.AcceptOnlyFromAmong(Enum.GetNames<RecoveryMode>());

        var set = new Command("set", "Set the recovery mode. A running daemon takes it up within a few seconds.");
        set.Arguments.Add(mode);
        set.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new SetRecoveryMode(parseResult.GetValue(mode), CliHost.LocalOperator), ct)
                .Tap(stored => Show(output, stored))
                .ToUnitResult(),
            cancellationToken));

        return set;
    }

    private static void Show(IOutput output, RecoveryModeDto stored) => output.Fields(
        ("Recovery mode", stored.Mode.ToString()),
        ("Changed", stored.ChangedAt?.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture) ?? "never"));
}
