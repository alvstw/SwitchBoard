using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Tests.Posture;

public sealed class ReadingTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    private static DataVersion Version(string text) => DataVersion.Create(text).Value;

    private static AccountName Account(string name) => AccountName.Create(name).Value;

    private static readonly VerifiedVersions VerifiedOn = VerifiedVersions.Of("27.0.1", "27.0.1");

    private static Maybe<MacOSVersion> Runs(string version) => MacOSVersion.Create(version).Value;

    /// <summary>The reading as it is when it was taken on a version of macOS its source was verified on.</summary>
    private static Reading Verified(Reading reading) => reading.TakenOn(Runs("27.0.1"), VerifiedOn);

    /// <summary>The same reading, taken every way that leaves it unverified: by nobody, on another version, and on a version that could not be told.</summary>
    private static Reading[] Unverified(Reading reading) =>
        [reading, reading.TakenOn(Runs("27.0.2"), VerifiedOn), reading.TakenOn(Runs("27.1"), VerifiedOn), reading.TakenOn(Runs("26.6"), VerifiedOn), reading.TakenOn(Maybe<MacOSVersion>.None, VerifiedOn)];

    public static TheoryData<Protection> Switches => [.. ProtectionFacts.All.Where(facts => facts.IsSwitch).Select(facts => facts.Protection)];

    public static TheoryData<Protection> Everything => [.. ProtectionFacts.All.Select(facts => facts.Protection)];

    [Fact]
    public void A_reading_holds_what_was_read_where_from_when_and_a_few_words()
    {
        var reading = Reading.Switched(Protection.Gatekeeper, on: true, "sysctl made.up", At, "A program is checked before it is first run.");

        Assert.Equal(Protection.Gatekeeper, reading.Protection);
        Assert.Equal(ReadingState.On, reading.State);
        Assert.Equal("sysctl made.up", reading.Source);
        Assert.Equal(At, reading.At);
        Assert.Equal("A program is checked before it is first run.", reading.Detail);
        Assert.Null(reading.NotReadBecause);
        Assert.Null(reading.Version);
        Assert.Empty(reading.Members);
    }

    // SECURITY INVARIANT: a protection whose switch protects stands protected when it is on and exposed when
    // it is off. It stands protected only as a reading taken on a version of macOS its source was verified on.
    [Theory]
    [InlineData(Protection.SystemIntegrityProtection)]
    [InlineData(Protection.SealedSystemVolume)]
    [InlineData(Protection.Gatekeeper)]
    [InlineData(Protection.AutomaticUpdateCheck)]
    [InlineData(Protection.AutomaticUpdateDownload)]
    [InlineData(Protection.AutomaticSystemUpdates)]
    [InlineData(Protection.AutomaticConfigurationData)]
    [InlineData(Protection.AutomaticCriticalUpdates)]
    public void A_switch_that_protects_stands_protected_when_on_and_exposed_when_off(Protection protection)
    {
        Assert.Equal(ReadingStanding.Protected, Verified(Reading.Switched(protection, on: true, "made up", At, "On.")).Standing);
        Assert.Equal(ReadingStanding.Exposed, Verified(Reading.Switched(protection, on: false, "made up", At, "Off.")).Standing);
    }

    // SECURITY INVARIANT: for a sharing service, automatic login, and the guest account, on is the danger. One
    // that is on stands exposed, and nothing that goes by the standing can show it as something good.
    [Theory]
    [InlineData(Protection.RemoteLogin)]
    [InlineData(Protection.ScreenSharing)]
    [InlineData(Protection.RemoteManagement)]
    [InlineData(Protection.FileSharing)]
    [InlineData(Protection.RemoteAppleEvents)]
    [InlineData(Protection.AutomaticLogin)]
    [InlineData(Protection.GuestAccount)]
    public void A_switch_that_exposes_stands_exposed_when_on_and_protected_when_off(Protection protection)
    {
        var on = Verified(Reading.Switched(protection, on: true, "made up", At, "On."));
        var off = Verified(Reading.Switched(protection, on: false, "made up", At, "Off."));

        Assert.Equal(ReadingState.On, on.State);
        Assert.Equal(ReadingStanding.Exposed, on.Standing);
        Assert.Equal(ReadingState.Off, off.State);
        Assert.Equal(ReadingStanding.Protected, off.Standing);
    }

    // ---- verified, and unverified ------------------------------------------------------------------------------

    // SECURITY INVARIANT: a reading is verified only when it was taken on a version of macOS its source was
    // verified on. One that nobody took is not, one taken on another version is not, and one taken where the
    // version could not be told is not: unknown is never taken for verified.
    [Fact]
    public void A_reading_is_verified_only_when_it_was_taken_on_a_version_its_source_was_verified_on()
    {
        var read = Reading.Switched(Protection.Gatekeeper, on: true, "sysctl made.up", At, "A program is checked before it is first run.");

        Assert.False(read.Verified);
        Assert.Null(read.VerifiedOn);

        var verified = read.TakenOn(Runs("27.0.1"), VerifiedOn);
        Assert.True(verified.Verified);
        Assert.Equal(VerifiedOn, verified.VerifiedOn);
        Assert.True(read.TakenOn(Runs("27.0.9"), VerifiedVersions.Of("27.0.1", "27.0")).Verified);

        Assert.All(Unverified(read).Skip(1), unverified =>
        {
            Assert.False(unverified.Verified);
            Assert.Equal(VerifiedOn, unverified.VerifiedOn);
        });

        // Taking it changes nothing else of it, and not the reading it was taken from.
        Assert.Equal((read.Protection, read.State, read.Source, read.At), (verified.Protection, verified.State, verified.Source, verified.At));
        Assert.False(read.Verified);
    }

    // SECURITY INVARIANT: an unverified reading never stands protected. What would stand protected stands
    // unverified, for every switch there is, whichever way its switch means and however it came to be
    // unverified. Nothing that counts or colours by how a reading stands can take it for protected.
    [Theory]
    [MemberData(nameof(Switches))]
    public void An_unverified_reading_that_would_stand_protected_stands_unverified(Protection protection)
    {
        var protects = ProtectionFacts.Of(protection).Sense == ProtectionSense.OnProtects;
        var wouldProtect = Reading.Switched(protection, on: protects, "made up", At, "A made-up answer.");

        Assert.Equal(ReadingStanding.Protected, Verified(wouldProtect).Standing);
        Assert.All(Unverified(wouldProtect), unverified =>
        {
            Assert.Equal(ReadingStanding.Unverified, unverified.Standing);
            Assert.Equal(wouldProtect.State, unverified.State);
        });
    }

    // An exposure is shown wherever it is seen. Read on a version nobody verified, it still stands exposed, and
    // carries the mark that says where it was read.
    [Theory]
    [MemberData(nameof(Switches))]
    public void An_unverified_reading_that_stands_exposed_still_stands_exposed_and_carries_the_mark(Protection protection)
    {
        var protects = ProtectionFacts.Of(protection).Sense == ProtectionSense.OnProtects;
        var exposes = Reading.Switched(protection, on: !protects, "made up", At, "A made-up answer.");

        Assert.Equal(ReadingStanding.Exposed, Verified(exposes).Standing);
        Assert.All(Unverified(exposes), unverified =>
        {
            Assert.Equal(ReadingStanding.Exposed, unverified.Standing);
            Assert.False(unverified.Verified);
        });
    }

    // What was not read stands not read, and what is not a switch is told and not judged, verified or not.
    [Fact]
    public void What_was_not_read_and_what_is_not_judged_stand_as_they_did_whether_verified_or_not()
    {
        var notRead = Reading.NotRead(Protection.Gatekeeper, NotReadReason.Refused, "made up", At, "macOS refused the account SwitchBoard runs as.");
        var version = Reading.Versioned(Protection.MalwareDefinitions, Version("5300"), "made up", At, "The version its bundle states.");
        var members = Reading.OfMembers(Protection.Administrators, [Account("avery")], "made up", At, "1 account is in the group.");

        Assert.All(Unverified(notRead).Append(Verified(notRead)), reading => Assert.Equal(ReadingStanding.NotRead, reading.Standing));
        Assert.All(Unverified(version).Append(Verified(version)), reading => Assert.Equal(ReadingStanding.NotJudged, reading.Standing));
        Assert.All(Unverified(members).Append(Verified(members)), reading => Assert.Equal(ReadingStanding.NotJudged, reading.Standing));
        Assert.Equal(["avery"], members.TakenOn(Runs("28"), VerifiedOn).Members.Select(member => member.Value));
        Assert.Equal("5300", version.TakenOn(Runs("28"), VerifiedOn).Version!.Value);
    }

    // The standings there are, written down: one is added on purpose, and none is renamed or renumbered.
    [Fact]
    public void The_standings_are_these()
    {
        Assert.Equal(
            [("NotRead", 0), ("Protected", 1), ("Exposed", 2), ("NotJudged", 3), ("Unverified", 4)],
            Enum.GetValues<ReadingStanding>().Select(standing => (standing.ToString(), (int)standing)));
    }

    // What was read on a version nobody verified says so in its own words, before anything else it says: which
    // macOS it was read on, that its source was not verified on that one, and which it was verified on.
    [Fact]
    public void The_detail_of_an_unverified_reading_says_first_where_it_was_read_and_where_its_source_was_verified()
    {
        var read = Reading.Switched(Protection.Gatekeeper, on: true, "sysctl made.up", At, "A program is checked before it is first run.");
        var ranged = VerifiedVersions.Of("26.4", "27.0");

        Assert.Equal("A program is checked before it is first run.", read.Detail);
        Assert.Equal("A program is checked before it is first run.", Verified(read).Detail);
        Assert.Equal(
            "Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1. A program is checked before it is first run.",
            read.TakenOn(Runs("27.1"), VerifiedOn).Detail);
        Assert.Equal(
            "Read on macOS 28, which its source was not verified on: it was verified on macOS 26.4 to 27.0. A program is checked before it is first run.",
            read.TakenOn(Runs("28"), ranged).Detail);
        Assert.Equal(
            "Read on a macOS whose version could not be told. Its source was verified on macOS 27.0.1, and not on this. A program is checked before it is first run.",
            read.TakenOn(Maybe<MacOSVersion>.None, VerifiedOn).Detail);

        // It is said of whatever was read: a switch either way, a version, and a group.
        var exposed = Reading.Switched(Protection.RemoteLogin, on: true, "made up", At, "launchd is told to run it.").TakenOn(Runs("27.1"), VerifiedOn);
        var version = Reading.Versioned(Protection.MalwareDefinitions, Version("5300"), "made up", At, "The version its bundle states.").TakenOn(Runs("27.1"), VerifiedOn);
        var members = Reading.OfMembers(Protection.Administrators, [Account("avery")], "made up", At, "1 account is in the group.").TakenOn(Runs("27.1"), VerifiedOn);
        Assert.All(new[] { exposed, version, members }, reading => Assert.StartsWith("Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1. ", reading.Detail, StringComparison.Ordinal));
        Assert.EndsWith(" 1 account is in the group.", members.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("avery", members.Detail, StringComparison.Ordinal);
    }

    // What was not read says why it was not, and nothing is put in front of that: it carries the mark all the same.
    [Fact]
    public void The_detail_of_what_was_not_read_says_why_and_the_reading_carries_the_mark()
    {
        var notRead = Reading.NotRead(Protection.Gatekeeper, NotReadReason.NotThere, "sysctl made.up", At, "This version of macOS has nothing of that name to ask.");

        var taken = notRead.TakenOn(Runs("28"), VerifiedOn);

        Assert.Equal("This version of macOS has nothing of that name to ask.", taken.Detail);
        Assert.False(taken.Verified);
        Assert.Equal(VerifiedOn, taken.VerifiedOn);
        Assert.Equal(NotReadReason.NotThere, taken.NotReadBecause);
    }

    // Taken twice, it is what it was last taken as, and says it once. And it is the source's own words that give
    // way at the limit, never the words that say it is unverified.
    [Fact]
    public void The_words_that_say_it_is_unverified_are_said_once_and_whole()
    {
        var read = Reading.Switched(Protection.Gatekeeper, on: true, "sysctl made.up", At, "A program is checked before it is first run.");
        var said = "Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1. ";

        var twice = read.TakenOn(Runs("26"), VerifiedOn).TakenOn(Runs("27.1"), VerifiedOn);
        var thenVerified = read.TakenOn(Runs("27.1"), VerifiedOn).TakenOn(Runs("27.0.1"), VerifiedOn);
        var tooLong = Reading.Switched(Protection.Gatekeeper, on: true, "made up", At, new string('x', PostureConsts.MaxDetailLength)).TakenOn(Runs("27.1"), VerifiedOn);

        Assert.Equal(said + "A program is checked before it is first run.", twice.Detail);
        Assert.Equal("A program is checked before it is first run.", thenVerified.Detail);
        Assert.Equal(ReadingStanding.Protected, thenVerified.Standing);
        Assert.Equal(said + new string('x', PostureConsts.MaxDetailLength - said.Length), tooLong.Detail);
        Assert.Equal(PostureConsts.MaxDetailLength, tooLong.Detail.Length);
    }

    // The two tables above are every switch there is: one added to the model is added to one of them on purpose.
    [Fact]
    public void Every_switch_is_in_one_of_the_two_tables_above()
    {
        Assert.Equal(15, ProtectionFacts.All.Count(facts => facts.IsSwitch));
        Assert.Equal(8, ProtectionFacts.All.Count(facts => facts.Sense == ProtectionSense.OnProtects));
        Assert.Equal(7, ProtectionFacts.All.Count(facts => facts.Sense == ProtectionSense.OnExposes));
    }

    // SECURITY INVARIANT: a source that cannot be read is not read: never on, never off, and neither protected
    // nor exposed, whichever way its switch means and whatever the reason.
    [Theory]
    [MemberData(nameof(Everything))]
    public void What_was_not_read_is_never_on_and_never_off(Protection protection)
    {
        Assert.All(Enum.GetValues<NotReadReason>(), why =>
        {
            var reading = Reading.NotRead(protection, why, "made up", At, "macOS refused the account SwitchBoard runs as.");

            Assert.Equal(ReadingState.NotRead, reading.State);
            Assert.Equal(ReadingStanding.NotRead, reading.Standing);
            Assert.Equal(why, reading.NotReadBecause);
            Assert.Null(reading.Version);
            Assert.Empty(reading.Members);
        });
    }

    // A version is not on or off, and is not made to be: the reading holds the version and is not judged.
    [Theory]
    [InlineData(Protection.MalwareDefinitions)]
    [InlineData(Protection.MalwareRemover)]
    public void A_reading_of_a_version_holds_the_version_and_is_neither_on_nor_off(Protection protection)
    {
        var reading = Reading.Versioned(protection, Version("5300"), "/made/up/Info.plist", At, "The version its bundle states.");

        Assert.Equal(ReadingState.Version, reading.State);
        Assert.Equal("5300", reading.Version!.Value);
        Assert.Equal(ReadingStanding.NotJudged, reading.Standing);
        Assert.Equal(ProtectionSense.NotASwitch, reading.Facts.Sense);
        Assert.Throws<ArgumentException>(() => Reading.Switched(protection, on: true, "made up", At, "On."));
        Assert.Throws<ArgumentException>(() => Reading.OfMembers(protection, [], "made up", At, "Nobody."));
    }

    [Fact]
    public void A_reading_of_a_group_holds_its_members_in_order_and_is_neither_on_nor_off()
    {
        var reading = Reading.OfMembers(Protection.Administrators, [Account("root"), Account("avery"), Account("blake")], "getgrnam(\"admin\")", At, "3 accounts are in the group.");

        Assert.Equal(ReadingState.Members, reading.State);
        Assert.Equal(["avery", "blake", "root"], reading.Members.Select(member => member.Value));
        Assert.Equal(ReadingStanding.NotJudged, reading.Standing);
        Assert.Throws<ArgumentException>(() => Reading.Switched(Protection.Administrators, on: true, "made up", At, "On."));
        Assert.Throws<ArgumentException>(() => Reading.Versioned(Protection.Administrators, Version("1"), "made up", At, "A version."));
    }

    [Theory]
    [MemberData(nameof(Switches))]
    public void A_switch_has_no_reading_that_is_a_version_or_a_group(Protection protection)
    {
        Assert.Throws<ArgumentException>(() => Reading.Versioned(protection, Version("1"), "made up", At, "A version."));
        Assert.Throws<ArgumentException>(() => Reading.OfMembers(protection, [Account("avery")], "made up", At, "1 account is in the group."));
    }

    [Fact]
    public void A_reading_holds_no_more_members_than_its_limit()
    {
        var full = Enumerable.Range(0, PostureConsts.MostMembers).Select(number => Account($"account{number}")).ToList();

        Assert.Equal(PostureConsts.MostMembers, Reading.OfMembers(Protection.Administrators, full, "made up", At, "Full.").Members.Count);
        Assert.Throws<ArgumentException>(() => Reading.OfMembers(Protection.Administrators, [.. full, Account("onemore")], "made up", At, "Too many."));
    }

    [Fact]
    public void A_protection_or_a_reason_that_is_none_is_a_defect_in_whoever_gave_it()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => Reading.Switched((Protection)0, on: true, "made up", At, "On."));
        Assert.Throws<ArgumentOutOfRangeException>(() => Reading.NotRead((Protection)99, NotReadReason.Refused, "made up", At, "Refused."));
        Assert.Throws<ArgumentOutOfRangeException>(() => Reading.NotRead(Protection.Gatekeeper, (NotReadReason)0, "made up", At, "No reason."));
    }

    // What a reading says in words reaches a terminal and a page. Whoever wrote the source, it carries no line
    // break and no control character, and it has an end.
    [Fact]
    public void The_words_of_a_reading_are_cleaned_and_bounded()
    {
        var reading = Reading.NotRead(
            Protection.Gatekeeper,
            NotReadReason.NotUnderstood,
            "  a source\r\nwith a second line\u001b[31m  ",
            At,
            new string('x', PostureConsts.MaxDetailLength) + "\nand more than fits");

        Assert.Equal("a source  with a second line [31m", reading.Source);
        Assert.Equal(new string('x', PostureConsts.MaxDetailLength), reading.Detail);
        Assert.DoesNotContain(reading.Source + reading.Detail, character => char.IsControl(character));
    }

    // A record prints everything it holds. A reading that ends up in a log line names nobody.
    [Fact]
    public void A_reading_printed_says_which_protection_and_what_state_and_names_nobody()
    {
        var reading = Reading.OfMembers(Protection.Administrators, [Account("avery"), Account("blake")], "made up", At, "2 accounts are in the group.");

        Assert.Equal("Administrators: Members", reading.ToString());
        Assert.DoesNotContain("avery", $"{reading}", StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("5300")]
    [InlineData("163")]
    [InlineData("1.2.3")]
    [InlineData("27.0.1-beta+4")]
    [InlineData("A_1")]
    public void A_version_is_kept_as_it_is_written(string written)
    {
        Assert.Equal(written, DataVersion.Create(written).Value.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("1 2")]
    [InlineData(".1")]
    [InlineData("-1")]
    [InlineData("1\n2")]
    [InlineData("1;rm")]
    [InlineData("5300\u001b[31m")]
    [InlineData("١٢٣")]
    [InlineData("123456789012345678901234567890123")]
    public void What_is_not_written_as_a_version_of_data_is_refused(string? written)
    {
        Assert.IsType<InvalidValueError>(DataVersion.Create(written).Error);
    }

    [Theory]
    [InlineData("root")]
    [InlineData("avery")]
    [InlineData("_mbsetupuser")]
    [InlineData("first.last-2")]
    [InlineData("DOMAIN\\avery")]
    [InlineData("zoë")]
    public void An_accounts_name_is_kept_as_macOS_gives_it(string name)
    {
        Assert.Equal(name, AccountName.Create(name).Value.Value);
    }

    // SECURITY INVARIANT: a name this Mac gave ends up on a terminal and on a page. One that could move a
    // cursor, hide text, or turn it round is no name.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("two words")]
    [InlineData("tab\there")]
    [InlineData("line\nbreak")]
    [InlineData("escape\u001b[2J")]
    [InlineData("nul\0")]
    [InlineData("right‮to-left")]
    [InlineData("zero​width")]
    [InlineData("no break")]
    public void A_name_that_would_not_show_as_it_is_is_refused(string? name)
    {
        Assert.IsType<InvalidValueError>(AccountName.Create(name).Error);
    }

    // Half of a pair of UTF-16 units is no character. It is made here, because an attribute cannot hold one.
    [Fact]
    public void A_name_with_half_a_character_in_it_is_refused()
    {
        Assert.IsType<InvalidValueError>(AccountName.Create("lone" + (char)0xD800).Error);
        Assert.IsType<InvalidValueError>(AccountName.Create((char)0xDC00 + "lone").Error);
    }

    [Fact]
    public void An_accounts_name_has_a_longest_length()
    {
        Assert.True(AccountName.Create(new string('a', PostureConsts.MaxAccountNameLength)).IsSuccess);
        Assert.True(AccountName.Create(new string('a', PostureConsts.MaxAccountNameLength + 1)).IsFailure);
    }
}
