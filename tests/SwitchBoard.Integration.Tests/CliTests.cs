using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using SwitchBoard.Cli;
using SwitchBoard.Cli.Commands.Machine.Posture;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Output;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Integration.Tests;

public sealed partial class CliTests
{
    [GeneratedRegex(@"^sb_[0-9a-f]{32}_[A-Za-z0-9_-]{43}$", RegexOptions.Multiline)]
    private static partial Regex BearerToken();

    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(TemporaryStore store, params string[] args)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var exitCode = await SwitchBoardCli.RunAsync(["--data-dir", store.DataDirectory, .. args], output, error);
        return (exitCode, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task The_first_token_can_be_issued_on_a_machine_with_no_database_yet()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, _) = await RunAsync(store, "platform", "access", "token", "issue", "--name", "dashboard", "--permission", "Observe", "--permission", "Control");

        Assert.Equal(0, exitCode);
        var bearer = BearerToken().Match(output).Value.Trim();
        Assert.NotEmpty(bearer);

        var grant = await store.RequestAsync(new AuthenticateAccessToken(bearer));
        Assert.Equal("dashboard", grant.Value.Name);
        Assert.Equal(AccessPermissions.Observe | AccessPermissions.Control, grant.Value.Permissions);

        var token = Assert.Single((await store.RequestAsync(new ListAccessTokens())).Value);
        Assert.NotNull(token.ExpiresAt);
        Assert.InRange(token.ExpiresAt.Value - token.IssuedAt, TimeSpan.FromDays(90) - TimeSpan.FromSeconds(1), TimeSpan.FromDays(90));
    }

    [Fact]
    public async Task Listing_never_shows_a_secret_and_revoking_ends_access()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (_, issueOutput, _) = await RunAsync(store, "platform", "access", "token", "issue", "--name", "dashboard", "--permission", "Administer", "--never-expires");
        var bearer = BearerToken().Match(issueOutput).Value.Trim();
        var id = bearer.Substring(3, 32);

        var (listExit, listOutput, _) = await RunAsync(store, "platform", "access", "token", "list");
        var (revokeExit, _, _) = await RunAsync(store, "platform", "access", "token", "revoke", id);
        var (_, listAfter, _) = await RunAsync(store, "platform", "access", "token", "list");

        Assert.Equal(0, listExit);
        Assert.Contains(id, listOutput, StringComparison.Ordinal);
        Assert.Contains("Active", listOutput, StringComparison.Ordinal);
        Assert.Contains("never", listOutput, StringComparison.Ordinal);
        Assert.DoesNotContain(bearer[36..], listOutput, StringComparison.Ordinal);
        Assert.Equal(0, revokeExit);
        Assert.Contains("Revoked", listAfter, StringComparison.Ordinal);
        Assert.Equal(new UnauthenticatedError(), (await store.RequestAsync(new AuthenticateAccessToken(bearer))).Error);
    }

    [Fact]
    public async Task Token_administration_is_audited_as_the_local_operator()
    {
        await using var store = await TemporaryStore.CreateAsync();
        var (_, issueOutput, _) = await RunAsync(store, "platform", "access", "token", "issue", "--name", "dashboard", "--permission", "Observe");
        await RunAsync(store, "platform", "access", "token", "revoke", BearerToken().Match(issueOutput).Value.Trim().Substring(3, 32));

        var entries = (await store.RequestAsync(new GetRecentControlAudit(10))).Value.Entries;

        Assert.Equal([ControlActionKind.RevokeAccessToken, ControlActionKind.IssueAccessToken], entries.Select(entry => entry.Action));
        Assert.All(entries, entry =>
        {
            Assert.Equal(ActorKind.LocalOperator, entry.Actor.Kind);
            Assert.Equal(Environment.UserName, entry.Actor.Name);
            Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        });
    }

    [Theory]
    [InlineData("platform", "access", "token", "issue", "--name", "x", "--permission", "None")]
    [InlineData("platform", "access", "token", "issue", "--name", "x", "--permission", "7")]
    [InlineData("platform", "access", "token", "issue", "--name", "x", "--permission", "Observe,Control")]
    [InlineData("platform", "access", "token", "issue", "--name", "x", "--permission", "Observe", "--expires-in-days", "0")]
    [InlineData("platform", "access", "token", "issue", "--name", "x")]
    [InlineData("platform", "access", "token", "issue", "--permission", "Observe")]
    [InlineData("platform", "access", "token", "revoke", "not-an-id")]
    public async Task Input_the_command_line_does_not_define_is_refused_before_anything_is_stored(params string[] args)
    {
        await using var store = await TemporaryStore.CreateAsync();

        var (exitCode, output, _) = await RunAsync(store, args);

        Assert.NotEqual(0, exitCode);
        Assert.DoesNotMatch(BearerToken(), output);
        Assert.Empty((await store.RequestAsync(new ListAccessTokens())).Value);
    }

    [Fact]
    public async Task A_refusal_by_the_model_is_reported_with_its_own_exit_code()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var blankName = await RunAsync(store, "platform", "access", "token", "issue", "--name", "   ", "--permission", "Observe");
        var unknownToken = await RunAsync(store, "platform", "access", "token", "revoke", Guid.CreateVersion7().ToString("N"));

        Assert.Equal(2, blankName.ExitCode);
        Assert.Contains("name", blankName.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(2, unknownToken.ExitCode);
        Assert.Contains("not found", unknownToken.Error, StringComparison.Ordinal);
    }

    // ---- the recovery mode ---------------------------------------------------------------------------------------

    [Fact]
    public async Task The_recovery_mode_is_off_on_a_machine_where_nobody_has_set_it_and_the_command_says_so()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, error) = await RunAsync(store, "network", "recovery", "mode", "show");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Matches(@"Recovery mode\s+Off", output);
        Assert.Matches(@"Changed\s+never", output);
    }

    // The command and the daemon do not talk to each other: the command writes the store, with the same
    // handler and the same audit entry as the call, and whatever runs on that store reads it.
    [Fact]
    public async Task Setting_the_recovery_mode_stores_it_for_whatever_runs_on_that_store_and_is_audited_as_the_local_operator()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var (setExit, setOutput, _) = await RunAsync(store, "network", "recovery", "mode", "set", "Watch");
        var (_, shown, _) = await RunAsync(store, "network", "recovery", "mode", "show");

        Assert.Equal(0, setExit);
        Assert.Matches(@"Recovery mode\s+Watch", setOutput);
        Assert.Matches(@"Changed\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z", setOutput);
        Assert.DoesNotContain("The recovery mode is", setOutput, StringComparison.Ordinal);
        Assert.Equal(shown, setOutput);
        Assert.Matches(@"Recovery mode\s+Watch", shown);
        Assert.Matches(@"Changed\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z", shown);
        Assert.Equal(RecoveryMode.Watch, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);

        var entry = Assert.Single((await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries);
        Assert.Equal(ControlActionKind.SetRecoveryMode, entry.Action);
        Assert.Equal(ActorKind.LocalOperator, entry.Actor.Kind);
        Assert.Equal(("Off", "Watch", ControlOutcome.Succeeded), (entry.PreviousValue, entry.RequestedValue, entry.Outcome));

        var (offExit, offOutput, _) = await RunAsync(store, "network", "recovery", "mode", "set", "Off");
        Assert.Equal(0, offExit);
        Assert.Matches(@"Recovery mode\s+Off", offOutput);
        Assert.Matches(@"Changed\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z", offOutput);
        Assert.DoesNotContain("The recovery mode is", offOutput, StringComparison.Ordinal);
        Assert.Equal(RecoveryMode.Off, (await store.RequestAsync(new GetRecoveryMode())).Value.Mode);
    }

    // SECURITY INVARIANT: a mode is set by its name, exactly as it is written, and by nothing else.
    [Theory]
    [InlineData("Automatic")]
    [InlineData("watch")]
    [InlineData("1")]
    [InlineData("7")]
    [InlineData("Off,Watch")]
    [InlineData("")]
    public async Task What_is_not_the_name_of_a_mode_is_refused_by_the_command_and_changes_nothing(string asked)
    {
        await using var store = await TemporaryStore.CreateAsync();

        var (exitCode, _, error) = await RunAsync(store, "network", "recovery", "mode", "set", asked);

        Assert.NotEqual(0, exitCode);
        Assert.NotEmpty(error);
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), (await store.RequestAsync(new GetRecoveryMode())).Value);
        Assert.Empty((await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries);
    }

    [Fact]
    public async Task Setting_the_recovery_mode_needs_a_mode()
    {
        await using var store = await TemporaryStore.CreateAsync();

        var (exitCode, _, error) = await RunAsync(store, "network", "recovery", "mode", "set");

        Assert.NotEqual(0, exitCode);
        Assert.NotEmpty(error);
    }

    // ---- the audit trail -----------------------------------------------------------------------------------------

    private static async Task ByHandAsync(TemporaryStore store, string sql, int changes = 1)
    {
        await using var connection = new SqliteConnection($"Data Source={store.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        Assert.Equal(changes, await command.ExecuteNonQueryAsync());
    }

    /// <summary>A trail of four entries, recorded by the command itself: a token issued and revoked, the monitor switched on and off.</summary>
    private static async Task RecordFourEntriesAsync(TemporaryStore store)
    {
        var (_, issued, _) = await RunAsync(store, "platform", "access", "token", "issue", "--name", "dashboard", "--permission", "Observe");
        await RunAsync(store, "network", "recovery", "mode", "set", "Watch");
        await RunAsync(store, "platform", "access", "token", "revoke", BearerToken().Match(issued).Value.Trim().Substring(3, 32));
        await RunAsync(store, "network", "recovery", "mode", "set", "Off");
    }

    // The command verifies now, by reading the store, as its other words read and write it: it does not ask the
    // daemon. It says what it found, and its exit code says the same to a script.
    [Fact]
    public async Task Verifying_an_intact_audit_trail_says_so_and_exits_with_zero()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);
        await RecordFourEntriesAsync(store);

        var (exitCode, output, error) = await RunAsync(store, "platform", "audit", "verify");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Matches(@"\AThe audit trail is intact\.\r?\n  Verified         \d{4}-\d{2}-\d{2} \d{2}:\d{2}Z\r?\n  Entries checked  4\r?\n\z", output);

        // Verifying is a question, not a control action: it leaves no entry in the trail it reads.
        Assert.Equal(4, (await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries.Count);
    }

    [Fact]
    public async Task Verifying_a_trail_that_was_never_written_to_finds_it_intact()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, error) = await RunAsync(store, "platform", "audit", "verify");

        Assert.Equal((0, string.Empty), (exitCode, error));
        Assert.StartsWith("The audit trail is intact.", output, StringComparison.Ordinal);
        Assert.Matches(@"Entries checked\s+0\b", output);
    }

    // SECURITY INVARIANT: a trail that does not verify is said with the place and the kind, as the daemon names
    // it, and the command exits with a code of its own: neither zero, which a script would take for intact, nor
    // the code of a refusal, which would say that nothing was found out.
    [Theory]
    [InlineData("UPDATE control_audit_entries SET requested_value = 'Off' WHERE sequence = 2", 1, 2, "Altered", "was changed after it was recorded")]
    [InlineData("DELETE FROM control_audit_entries WHERE sequence = 3", 2, 3, "Removed", "an entry was taken out")]
    [InlineData("DELETE FROM control_audit_entries WHERE sequence = 4", 3, 4, "Removed", "an entry was taken out")]
    [InlineData("UPDATE control_audit_entries SET link = randomblob(32) WHERE sequence = 1", 0, 1, "ReorderedOrReplaced", "it is not the entry that was recorded there")]
    public async Task Verifying_a_trail_that_does_not_verify_names_the_first_break_and_exits_with_a_code_of_its_own(
        string writtenAroundTheCommand, int entriesChecked, int sequence, string kind, string meaning)
    {
        await using var store = await TemporaryStore.CreateAsync();
        await RecordFourEntriesAsync(store);
        await ByHandAsync(store, writtenAroundTheCommand);

        var (exitCode, output, error) = await RunAsync(store, "platform", "audit", "verify");

        Assert.Equal(3, exitCode);
        Assert.Equal((3, 0, 2), (CliHost.DoesNotHold, CliHost.Success, CliHost.Refused));
        Assert.Empty(error);
        Assert.StartsWith("The audit trail does not verify.", output, StringComparison.Ordinal);
        Assert.Matches($@"Entries checked\s+{entriesChecked}\b", output);
        Assert.Matches($@"First break\s+entry {sequence}\b", output);
        Assert.Matches($@"Kind\s+{kind}\r?\n", output);
        Assert.Contains(meaning, output, StringComparison.Ordinal);
        Assert.Contains("What the trail holds from that entry on is not vouched for.", output, StringComparison.Ordinal);

        // It is evidence, and stops nothing: the command still records.
        Assert.Equal(0, (await RunAsync(store, "network", "recovery", "mode", "set", "Watch")).ExitCode);
    }

    // A store that cannot be read is a refusal, like any other: in words on the error stream, and with the
    // code of a refusal, so that it is not taken for a trail that was read and does not verify.
    [Fact]
    public async Task A_trail_that_cannot_be_read_is_a_refusal_and_not_a_finding()
    {
        await using var store = await TemporaryStore.CreateAsync();
        await RecordFourEntriesAsync(store);
        await ByHandAsync(store, "ALTER TABLE control_audit_entries RENAME TO somewhere_else", changes: 0);

        var (exitCode, output, error) = await RunAsync(store, "platform", "audit", "verify");

        Assert.Equal(2, exitCode);
        Assert.Empty(output);
        Assert.Contains("The audit trail was not verified: the store refused (SQLite result code 1).", error, StringComparison.Ordinal);
    }

    // A route, a page, and a command word are the same words in the same order: whose it is first.
    [Fact]
    public async Task The_words_are_platform_audit_verify_and_nothing_else_verifies()
    {
        await using var store = await TemporaryStore.CreateAsync();

        foreach (var words in new string[][] { ["audit", "verify"], ["platform", "verify"], ["platform", "audit"], ["platform", "audit", "verify", "now"] })
        {
            var (exitCode, output, _) = await RunAsync(store, words);

            Assert.True(exitCode != 0, $"'{string.Join(' ', words)}' was taken.");
            Assert.DoesNotContain("The audit trail is intact.", output, StringComparison.Ordinal);
        }

        Assert.Equal(0, (await RunAsync(store, "platform", "audit", "verify")).ExitCode);
    }

    // ---- this Mac's posture --------------------------------------------------------------------------------------

    private static readonly DateTimeOffset ReadAt = new(2026, 10, 11, 8, 5, 0, TimeSpan.Zero);

    private static ProtectionReadingDto Row(
        Protection protection,
        ReadingState state,
        string detail,
        NotReadReason? why = null,
        string? version = null,
        int? members = null,
        IReadOnlyList<string>? names = null)
    {
        var facts = ProtectionFacts.Of(protection);
        var standing = state switch
        {
            ReadingState.On => facts.Sense == ProtectionSense.OnProtects ? ReadingStanding.Protected : ReadingStanding.Exposed,
            ReadingState.Off => facts.Sense == ProtectionSense.OnProtects ? ReadingStanding.Exposed : ReadingStanding.Protected,
            ReadingState.NotRead => ReadingStanding.NotRead,
            _ => ReadingStanding.NotJudged,
        };

        return new ProtectionReadingDto(protection, facts.Name, facts.Sense, state, standing, $"made-up:{protection}", ReadAt, detail, why, version, members, names);
    }

    private static PostureDto MadeUpPosture() => new(
        ReadAt,
        [
            Row(Protection.SystemIntegrityProtection, ReadingState.On, "Every part of it is enforced."),
            Row(Protection.Gatekeeper, ReadingState.Off, "A program is run without being checked first."),
            Row(Protection.MalwareDefinitions, ReadingState.Version, "The version its bundle states.", version: "5300"),
            Row(Protection.AutomaticUpdateCheck, ReadingState.NotRead, "macOS refused to open it for the account that read it.", NotReadReason.Refused),
            Row(Protection.RemoteLogin, ReadingState.On, "launchd is told to run it."),
            Row(Protection.ScreenSharing, ReadingState.Off, "launchd is told not to run it."),
            Row(Protection.Administrators, ReadingState.Members, "3 accounts are in the group.", members: 3, names: ["avery", "blake", "root"]),
        ]);

    [Fact]
    public void Posture_is_shown_as_a_listing_with_what_each_protection_says_where_from_and_when()
    {
        using var writer = new StringWriter();

        PostureCommands.Show(new PlainOutput(writer), MadeUpPosture());

        var shown = writer.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries).Select(line => string.Join(' ', line.Split(' ', StringSplitOptions.RemoveEmptyEntries))).ToList();
        Assert.Equal(
            [
                "As of 2026-10-11 08:05Z",
                "| Protection | State | Stands | Read from | Detail |",
                shown[2],
                "| System integrity protection | On | protected | made-up:SystemIntegrityProtection | Every part of it is enforced. |",
                "| Gatekeeper | Off | exposed | made-up:Gatekeeper | A program is run without being checked first. |",
                "| Malware definitions | 5300 | - | made-up:MalwareDefinitions | The version its bundle states. |",
                "| Automatic check for updates | Not read | not read | made-up:AutomaticUpdateCheck | macOS refused to open it for the account that read it. |",
                "| Remote Login | On | exposed | made-up:RemoteLogin | launchd is told to run it. |",
                "| Screen Sharing | Off | protected | made-up:ScreenSharing | launchd is told not to run it. |",
                "| Administrators | 3 | - | made-up:Administrators | 3 accounts are in the group: avery, blake, root. |",
            ],
            shown);
    }

    // SECURITY INVARIANT: what is shown as good or bad goes by how a reading stands, never by "on" or "off". A
    // sharing service that is on is exposed in the word and in the tone, and what was not read is neither.
    [Fact]
    public void A_danger_that_is_on_is_never_shown_as_something_good()
    {
        var output = new ListingOnly();

        PostureCommands.Show(output, MadeUpPosture());

        (string State, Tone StateTone, string Stands, Tone StandsTone) Shown(string protection)
        {
            var row = output.Rows.Single(cells => cells[0].Text == protection);
            return (row[1].Text, row[1].Tone, row[2].Text, row[2].Tone);
        }

        Assert.Equal(("On", Tone.Good, "protected", Tone.Good), Shown("System integrity protection"));
        Assert.Equal(("Off", Tone.Bad, "exposed", Tone.Bad), Shown("Gatekeeper"));
        Assert.Equal(("On", Tone.Bad, "exposed", Tone.Bad), Shown("Remote Login"));
        Assert.Equal(("Off", Tone.Good, "protected", Tone.Good), Shown("Screen Sharing"));
        Assert.Equal(("Not read", Tone.Caution, "not read", Tone.Caution), Shown("Automatic check for updates"));
        Assert.Equal(("5300", Tone.Plain, "-", Tone.Plain), Shown("Malware definitions"));
        Assert.Equal(("3", Tone.Plain, "-", Tone.Plain), Shown("Administrators"));

        // Whatever a reading says, the row that says "On" in the good tone is one whose switch protects.
        Assert.All(
            output.Rows.Where(cells => cells[1] is { Text: "On", Tone: Tone.Good }),
            cells => Assert.Equal(ProtectionSense.OnProtects, ProtectionFacts.All.Single(facts => facts.Name == cells[0].Text).Sense));
    }

    // SECURITY INVARIANT: what was read on a version of macOS its source was not verified on is never shown as
    // protected. It says "unverified" where a reading says how it stands, and both it and what it read are in
    // the tone of caution, never the good one. An exposure read there is shown as the exposure it is.
    [Fact]
    public void What_is_unverified_is_shown_as_unverified_in_the_tone_of_caution_and_never_as_something_good()
    {
        const string unverified = "Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1. ";
        var output = new ListingOnly();
        var posture = new PostureDto(
            ReadAt,
            [
                Row(Protection.SystemIntegrityProtection, ReadingState.On, unverified + "Every part of it is enforced.") with { Standing = ReadingStanding.Unverified, VerifiedOn = "macOS 27.0.1" },
                Row(Protection.ScreenSharing, ReadingState.Off, unverified + "launchd is told not to run it.") with { Standing = ReadingStanding.Unverified, VerifiedOn = "macOS 27.0.1" },
                Row(Protection.RemoteLogin, ReadingState.On, unverified + "launchd is told to run it.") with { VerifiedOn = "macOS 27.0.1" },
                Row(Protection.Gatekeeper, ReadingState.On, "A program is checked before it is first run.") with { Verified = true, VerifiedOn = "macOS 27.0.1" },
            ]);

        PostureCommands.Show(output, posture);

        (string State, Tone StateTone, string Stands, Tone StandsTone) Shown(string protection)
        {
            var row = output.Rows.Single(cells => cells[0].Text == protection);
            return (row[1].Text, row[1].Tone, row[2].Text, row[2].Tone);
        }

        Assert.Equal(("On", Tone.Caution, "unverified", Tone.Caution), Shown("System integrity protection"));
        Assert.Equal(("Off", Tone.Caution, "unverified", Tone.Caution), Shown("Screen Sharing"));
        Assert.Equal(("On", Tone.Bad, "exposed", Tone.Bad), Shown("Remote Login"));
        Assert.Equal(("On", Tone.Good, "protected", Tone.Good), Shown("Gatekeeper"));

        // Whatever is in the good tone stands protected, and nothing else is.
        Assert.All(output.Rows, cells => Assert.Equal(cells[2].Text == "protected", cells[2].Tone == Tone.Good));
        Assert.StartsWith(unverified, output.Rows[0][4].Text, StringComparison.Ordinal);
    }

    // Every way a reading can stand has a word of its own, and only one of them is in the good tone.
    [Fact]
    public void Every_way_a_reading_stands_is_shown_by_its_own_word()
    {
        var output = new ListingOnly();
        var rows = Enum.GetValues<ReadingStanding>()
            .Select(standing => Row(Protection.Gatekeeper, ReadingState.On, "A made-up answer.") with { Standing = standing })
            .ToList();

        PostureCommands.Show(output, new PostureDto(ReadAt, rows));

        Assert.Equal(
            [("not read", Tone.Caution), ("protected", Tone.Good), ("exposed", Tone.Bad), ("-", Tone.Plain), ("unverified", Tone.Caution)],
            output.Rows.Select(cells => (cells[2].Text, cells[2].Tone)));
    }

    [Fact]
    public void A_group_whose_members_are_not_named_is_shown_by_how_many_it_has()
    {
        using var writer = new StringWriter();
        var counted = Row(Protection.Administrators, ReadingState.Members, "3 accounts are in the group.", members: 3);

        PostureCommands.Show(new PlainOutput(writer), new PostureDto(ReadAt, [counted]));

        Assert.Contains("| 3     | -      | made-up:Administrators | 3 accounts are in the group. |", writer.ToString(), StringComparison.Ordinal);
    }

    // The word, from end to end, on the Mac the tests run on: it reads this Mac there and then, as the account
    // that runs it, and shows every protection. What this Mac says is its own business and is not asserted.
    [Fact]
    public async Task The_posture_word_reads_this_Mac_and_shows_every_protection()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, output, error) = await RunAsync(store, "machine", "posture", "show");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Matches(@"As of\s+\d{4}-\d{2}-\d{2} \d{2}:\d{2}Z", output);
        var rows = output.Split(Environment.NewLine).Where(line => line.StartsWith("| ", StringComparison.Ordinal)).Skip(2).ToList();
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Name), rows.Select(row => row.Split('|')[1].Trim()));
        // Every way a reading can stand, "unverified" among them: on a version of macOS a source was not verified
        // on, which is what a build runner's Mac may well run, a switch that reads the protecting way says so.
        Assert.All(rows, row => Assert.Contains(row.Split('|')[3].Trim(), new[] { "protected", "exposed", "unverified", "not read", "-" }));

        // Reading posture is not a control action, and the command stores nothing for it.
        Assert.Empty((await store.RequestAsync(new GetRecentControlAudit(50))).Value.Entries);
    }

    [Theory]
    [InlineData("machine")]
    [InlineData("machine", "posture")]
    [InlineData("machine", "posture", "set")]
    [InlineData("machine", "posture", "show", "--with-names")]
    public async Task The_machine_words_are_only_the_ones_there_are(params string[] args)
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var (exitCode, _, _) = await RunAsync(store, args);

        Assert.NotEqual(0, exitCode);
    }

    /// <summary>An output that keeps the rows of a listing with their tones, so that a test can read both.</summary>
    private sealed class ListingOnly : IOutput
    {
        public List<IReadOnlyList<Cell>> Rows { get; } = [];

        public void Line(string text, Tone tone)
        {
        }

        public void Blank()
        {
        }

        public void Fields(IReadOnlyList<(string Label, string Value)> fields)
        {
        }

        public void Listing(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<Cell>> rows) => Rows.AddRange(rows);

        public void Outcome(string word, Tone tone, string claim, IReadOnlyList<string> details)
        {
        }

        public void Verbatim(string line)
        {
        }
    }

    [Fact]
    public async Task A_store_word_makes_a_missing_store_and_brings_it_up_to_date_before_answering()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);
        Assert.False(Directory.Exists(store.DataDirectory));
        Assert.False(File.Exists(store.DatabasePath));

        var (exitCode, output, error) = await RunAsync(store, "platform", "access", "token", "list");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Equal("No access tokens." + Environment.NewLine, output);
        Assert.True(File.Exists(store.DatabasePath));
        Assert.Empty(await store.MigrateAsync());
    }
}
