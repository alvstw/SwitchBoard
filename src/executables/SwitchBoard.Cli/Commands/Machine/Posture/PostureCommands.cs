using System.CommandLine;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Messaging;

namespace SwitchBoard.Cli.Commands.Machine.Posture;

internal static class PostureCommands
{
    public static Command Create(Option<DirectoryInfo?> dataDirectory, bool storageAvailable)
    {
        var posture = new Command("posture", "Whether this Mac's own protections are on.");
        posture.Subcommands.Add(CreateShow(dataDirectory, storageAvailable));
        return posture;
    }

    private static Command CreateShow(Option<DirectoryInfo?> dataDirectory, bool storageAvailable)
    {
        var show = new Command("show", "Read this Mac's protections now, as the account that runs the command.");

        // The reading is made by the account that runs the command, from what that account may read of this
        // Mac. It needs no store; the module is asked through its contract, with the members named.
        show.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new GetPosture(WithMemberNames: true), ct)
                .Tap(posture => Show(output, posture))
                .ToUnitResult(),
            cancellationToken,
            storageAvailable));

        return show;
    }

    internal static void Show(IOutput output, PostureDto posture)
    {
        output.Fields(("As of", posture.AsOf.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture)));
        output.Blank();
        output.Listing(
            ["Protection", "State", "Stands", "Read from", "Detail"],
            posture.Protections.Select(IReadOnlyList<Cell> (reading) =>
            [
                Cell.Of(reading.Name),
                Cell.Of(State(reading), ToneOf(reading.Standing)),
                Cell.Of(Stands(reading.Standing), ToneOf(reading.Standing)),
                Cell.Of(reading.Source),
                Cell.Of(Detail(reading)),
            ]));
    }

    private static string State(ProtectionReadingDto reading) => reading.State switch
    {
        ReadingState.On => "On",
        ReadingState.Off => "Off",
        ReadingState.Version => reading.Version ?? "?",
        ReadingState.Members => (reading.Members ?? 0).ToString(CultureInfo.InvariantCulture),
        _ => "Not read",
    };

    // SECURITY INVARIANT: what is shown as good or bad goes by how the reading stands, never by "on" or "off".
    // A sharing service that is on is shown as exposed, in the word and in the colour. What was read on a
    // version of macOS its source was not verified on says "unverified", in the tone of caution: only what
    // stands protected is ever in the good tone.
    private static string Stands(ReadingStanding standing) => standing switch
    {
        ReadingStanding.Protected => "protected",
        ReadingStanding.Exposed => "exposed",
        ReadingStanding.NotJudged => "-",
        ReadingStanding.Unverified => "unverified",
        _ => "not read",
    };

    private static Tone ToneOf(ReadingStanding standing) => standing switch
    {
        ReadingStanding.Protected => Tone.Good,
        ReadingStanding.Exposed => Tone.Bad,
        ReadingStanding.NotJudged => Tone.Plain,
        ReadingStanding.Unverified => Tone.Caution,
        _ => Tone.Caution,
    };

    // Who belongs to a group is shown when the answer names them, after how many there are.
    private static string Detail(ProtectionReadingDto reading) =>
        reading.MemberNames is { Count: > 0 } names ? $"{reading.Detail.TrimEnd('.')}: {string.Join(", ", names)}." : reading.Detail;
}
