using System.CommandLine;
using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Output;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Cli.Commands.Platform.Audit;

internal static class AuditCommands
{
    public static Command Create(Option<DirectoryInfo?> dataDirectory)
    {
        var audit = new Command("audit", "The audit trail: the record of every control action.");
        audit.Subcommands.Add(CreateVerify(dataDirectory));
        return audit;
    }

    private static Command CreateVerify(Option<DirectoryInfo?> dataDirectory)
    {
        var verify = new Command(
            "verify",
            "Verify the audit trail's chain now, reading the store: every entry carries a link made from the entry before it and its own content. "
            + $"Exits with {CliHost.Success} when the trail is intact, with {CliHost.DoesNotHold} when it is not, and with {CliHost.Refused} when it could not be read. "
            + "An intact chain shows that nothing changed, removed, or moved an entry without making the links again; whoever can write the store can make them again.");
        verify.SetAction((parseResult, cancellationToken) => CliHost.RunAsync(
            parseResult,
            dataDirectory,
            (bus, _, output, ct) => bus
                .RequestAsync(new VerifyAuditTrail(), ct)
                .Map(integrity =>
                {
                    Show(output, integrity);
                    return integrity.Intact ? CliHost.Success : CliHost.DoesNotHold;
                }),
            cancellationToken));

        return verify;
    }

    // What was met, then where, then its kind as the daemon names it, then what it means for the rest.
    private static void Show(IOutput output, AuditIntegrityDto integrity)
    {
        var verified = ("Verified", integrity.AsOf.ToString("yyyy-MM-dd HH:mm'Z'", CultureInfo.InvariantCulture));
        var followed = ("Entries checked", integrity.EntriesChecked.ToString(CultureInfo.InvariantCulture));

        if (integrity.FirstBreak is not { } broken)
        {
            output.Success("The audit trail is intact.");
            output.Fields(verified, followed);
            return;
        }

        output.Error("The audit trail does not verify.");
        output.Fields(
            verified,
            followed,
            ("First break", string.Create(CultureInfo.InvariantCulture, $"entry {broken.Sequence}")),
            ("Kind", broken.Kind.ToString()));
        output.Line(broken.Kind switch
        {
            AuditBreakKind.Altered => "What that entry says does not match the link it carries: it was changed after it was recorded.",
            AuditBreakKind.Removed => "That number is missing from the trail: an entry was taken out.",
            AuditBreakKind.ReorderedOrReplaced => "That entry carries no link, or one that does not follow from the entry before it: it is not the entry that was recorded there.",
            _ => "The kind of the break is not one this command knows.",
        });
        output.Line("The entries before it follow from each other. What the trail holds from that entry on is not vouched for.");
    }
}
