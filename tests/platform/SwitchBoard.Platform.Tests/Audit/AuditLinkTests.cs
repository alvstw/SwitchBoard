using System.Buffers.Binary;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Audit;

/// <summary>
/// The link an entry of the audit trail carries, and the one encoding it is made over. The encoding is held to
/// answers that were worked out by hand: if it changed, every trail that exists would look tampered with, and
/// a test has to fail first.
/// </summary>
public sealed class AuditLinkTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 10, 8, 0, 0, 123, TimeSpan.Zero);

    /// <summary>The first entry of a trail: the operator switched the monitor on at the command line.</summary>
    private static readonly AuditEntryContent First = new(
        Id: Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b5"),
        OccurredAt: 1_791_619_200_123,
        ActorKind: 2,
        ActorTokenId: null,
        ActorName: "operator",
        Action: 6,
        Target: "recovery mode",
        PreviousValue: "Off",
        RequestedValue: "Watch",
        Outcome: 1,
        Reason: null);

    /// <summary>The entry after it: a token asked for a member the group does not have, in text that is not ASCII.</summary>
    private static readonly AuditEntryContent Second = new(
        Id: Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6"),
        OccurredAt: 1_791_619_200_124,
        ActorKind: 1,
        ActorTokenId: Guid.Parse("0192e000-0000-7000-8000-00000000abcd"),
        ActorName: "dashboard",
        Action: 1,
        Target: "Exit",
        PreviousValue: null,
        RequestedValue: "東京 ✈",
        Outcome: 2,
        Reason: "'東京 ✈' is not a member of proxy group 'Exit'.");

    // What the first entry is hashed as, byte for byte, written out by hand from the encoding's description.
    private const string FirstEncoded =
        "0000000000000000000000000000000000000000000000000000000000000000" // the link before: the origin, 32 zero bytes
        + "01" // the encoding's number
        + "0000000000000001" // the entry's number in the trail: 1
        + "0192f0c1a2b37c4d8e5f60718293a4b5" // id, in the order its text is written in
        + "000001a124d3747b" // occurred at: 1791619200123 ms, 2026-10-10T08:00:00.123Z
        + "0000000000000002" // actor kind: LocalOperator
        + "00" // no actor token id
        + "00000008" + "6f70657261746f72" // actor name: 8 bytes, "operator"
        + "0000000000000006" // action: SetRecoveryMode
        + "0000000d" + "7265636f76657279206d6f6465" // target: 13 bytes, "recovery mode"
        + "01" + "00000003" + "4f6666" // previous value: there is one, 3 bytes, "Off"
        + "01" + "00000005" + "5761746368" // requested value: there is one, 5 bytes, "Watch"
        + "0000000000000001" // outcome: Succeeded
        + "00"; // no reason

    // The SHA-256 of those bytes, from a tool that is not this code.
    private const string FirstLink = "4a8b149f2c91b5ea5cd9066d31e001cd2260cb2be1b1c69e5249f698868f32a2";

    private const string SecondEncoded =
        FirstLink // the link before: the first entry's
        + "01" // the encoding's number
        + "0000000000000002" // the entry's number in the trail: 2
        + "0192f0c1a2b37c4d8e5f60718293a4b6" // id
        + "000001a124d3747c" // occurred at: a millisecond later
        + "0000000000000001" // actor kind: AccessToken
        + "01" + "0192e00000007000800000000000abcd" // actor token id: there is one
        + "00000009" + "64617368626f617264" // actor name: 9 bytes, "dashboard"
        + "0000000000000001" // action: SelectProxy
        + "00000004" + "45786974" // target: 4 bytes, "Exit"
        + "00" // no previous value
        + "01" + "0000000a" + "e69db1e4baac20e29c88" // requested value: 10 bytes of UTF-8 for six characters
        + "0000000000000002" // outcome: Rejected
        + "01" + "00000033" + "27e69db1e4baac20e29c8827206973206e6f742061206d656d626572206f662070726f78792067726f7570202745786974272e"; // reason: 51 bytes

    private const string SecondLink = "90cdb17e994935724a040e39989e26a732188f09c7462040a0184032c6ebe368";

    private static ControlAuditEntry Entry(
        Actor? actor = null,
        ControlActionKind kind = ControlActionKind.SelectProxy,
        string target = "Exit",
        string? requested = "seattle",
        string? previous = "tokyo",
        ControlOutcome outcome = ControlOutcome.Rejected,
        string? reason = "refused",
        DateTimeOffset? at = null,
        Guid? id = null) => ControlAuditEntry.Record(
            new ControlAuditEntryId(id ?? Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b5")),
            at ?? At,
            actor ?? Actor.ForAccessToken(new AccessTokenId(Guid.Parse("0192e000-0000-7000-8000-00000000abcd")), "dashboard").Value,
            new ControlAction(kind, target, requested).WithPreviousValue(previous),
            outcome,
            reason);

    // ---- the encoding, held to answers worked out by hand ---------------------------------------------------------

    // SECURITY INVARIANT: the encoding of what a link is made over never changes for entries that exist. These
    // two answers were worked out by hand and hashed by another tool. If either stops being what the model
    // makes, the encoding changed, and every trail recorded before would be said to be tampered with.
    [Fact]
    public void A_link_is_the_sha_256_of_the_link_before_and_the_entry_as_these_bytes()
    {
        // The answers are what the bytes written out above hash to: the test's own arithmetic is checked first.
        Assert.Equal(FirstLink, Convert.ToHexStringLower(SHA256.HashData(Convert.FromHexString(FirstEncoded))));
        Assert.Equal(SecondLink, Convert.ToHexStringLower(SHA256.HashData(Convert.FromHexString(SecondEncoded))));

        var first = AuditLink.Origin.Then(1, First);
        var second = first.Then(2, Second);

        Assert.Equal(FirstLink, first.ToString());
        Assert.Equal(SecondLink, second.ToString());
        Assert.Equal(Convert.FromHexString(SecondLink), second.ToArray());
    }

    // The same two entries as the model records them and as the store hands them back: the entry says what of
    // it is linked, and it is the plain values the answers above were made from.
    [Fact]
    public void An_entry_gives_what_its_link_is_made_over_as_the_plain_values_the_store_keeps()
    {
        var first = ControlAuditEntry.Record(
            new ControlAuditEntryId(First.Id),
            At.AddTicks(9_999),
            Actor.ForLocalOperator("operator").Value,
            new ControlAction(ControlActionKind.SetRecoveryMode, "recovery mode", "Watch").WithPreviousValue("Off"),
            ControlOutcome.Succeeded,
            reason: null);
        var second = ControlAuditEntry.Record(
            new ControlAuditEntryId(Second.Id),
            At.AddMilliseconds(1),
            Actor.ForAccessToken(new AccessTokenId(Second.ActorTokenId!.Value), "dashboard").Value,
            new ControlAction(ControlActionKind.SelectProxy, "Exit", "東京 ✈"),
            ControlOutcome.Rejected,
            "'東京 ✈' is not a member of proxy group 'Exit'.");

        // An instant is linked as the millisecond the store keeps it as: what is finer is not kept, so it is
        // not linked, or no entry would match its link once it was read back.
        Assert.Equal(First with { EncodingVersion = 2 }, first.Content);
        Assert.Equal(Second with { EncodingVersion = 2 }, second.Content);
        // Historic v1 vectors above remain untouched; newly recorded entries explicitly use v2.
        Assert.Equal(2, first.Content.EncodingVersion);
        Assert.NotEqual(SecondLink, AuditLink.Origin.Then(1, first.Content).Then(2, second.Content).ToString());
    }

    [Fact]
    public void The_first_entry_of_all_is_linked_to_thirty_two_zero_bytes()
    {
        Assert.Equal(32, AuditLink.Length);
        Assert.Equal(new byte[32], AuditLink.Origin.ToArray());
        Assert.Equal(new string('0', 64), AuditLink.Origin.ToString());
        Assert.Equal(AuditLink.Origin, AuditLink.Create(new byte[32]).Value);
        Assert.Equal(AuditChainStart.OfTheWholeTrail, new AuditChainStart(0, AuditLink.Origin));
    }

    // ---- everything a person can read of an entry is in its link --------------------------------------------------

    public static TheoryData<string, AuditEntryContent> OneFieldChanged => new()
    {
        { "the id", First with { Id = Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6") } },
        { "the instant, by a millisecond", First with { OccurredAt = First.OccurredAt + 1 } },
        { "the actor's kind", First with { ActorKind = 1 } },
        { "the actor's token, from none to one", First with { ActorTokenId = Guid.Parse("0192e000-0000-7000-8000-00000000abcd") } },
        { "the actor's name", First with { ActorName = "Operator" } },
        { "the action", First with { Action = 3 } },
        { "the target", First with { Target = "recovery  mode" } },
        { "the previous value", First with { PreviousValue = "Watch" } },
        { "the previous value, to none", First with { PreviousValue = null } },
        { "the previous value, to an empty one", First with { PreviousValue = string.Empty } },
        { "the requested value", First with { RequestedValue = "Off" } },
        { "the requested value, to none", First with { RequestedValue = null } },
        { "the outcome", First with { Outcome = 3 } },
        { "the outcome, by a number that is the same in its low half", First with { Outcome = 1 + (1L << 32) } },
        { "the reason, from none to one", First with { Reason = "No reason was recorded." } },
        { "the reason, from none to an empty one", First with { Reason = string.Empty } },
    };

    [Theory]
    [MemberData(nameof(OneFieldChanged))]
    public void Changing_any_one_field_changes_the_link(string changed, AuditEntryContent content)
    {
        var link = AuditLink.Origin.Then(1, content);

        Assert.True(!link.Equals(AuditLink.Origin.Then(1, First)), $"An entry that differs in {changed} has the link of the one it differs from.");
        Assert.NotEqual(FirstLink, link.ToString());
    }

    [Fact]
    public void The_same_entry_at_another_place_or_after_another_entry_has_another_link()
    {
        var here = AuditLink.Origin.Then(1, First);

        Assert.NotEqual(here, AuditLink.Origin.Then(2, First));
        Assert.NotEqual(here, AuditLink.Origin.Then(-1, First));
        Assert.NotEqual(here, here.Then(1, First));
        Assert.NotEqual(here.Then(2, Second), AuditLink.Origin.Then(2, Second));

        // And made again from the same, it is the same: nothing but the link before, the number, and the entry is in it.
        Assert.Equal(here, AuditLink.Origin.Then(1, First));
        Assert.Equal(here.GetHashCode(), AuditLink.Origin.Then(1, First).GetHashCode());
        Assert.True(here.Equals((object)AuditLink.Create(Convert.FromHexString(FirstLink)).Value));
    }

    // A field that is added to an entry and not to what is linked could be changed without the chain showing
    // it. The fields of an entry are counted here against the fields of what is linked, so that cannot happen
    // quietly; and the answer the trail gives a caller has no field that is not among them.
    [Fact]
    public void Every_field_a_person_can_read_of_an_entry_is_in_what_is_linked()
    {
        static string[] Names(Type type) => [.. type.GetProperties(BindingFlags.Public | BindingFlags.Instance).Select(property => property.Name).Order(StringComparer.Ordinal)];

        var linked = Names(typeof(AuditEntryContent));
        var ofAnEntry = Names(typeof(ControlAuditEntry)).Except([nameof(ControlAuditEntry.Content)]).ToArray();
        var answered = Names(typeof(ControlAuditEntryDto)).Except([nameof(ControlAuditEntryDto.Actor)])
            .Concat(Names(typeof(ActorDto)).Select(name => name == nameof(ActorDto.TokenId) ? "ActorTokenId" : $"Actor{name}"))
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(14, linked.Length);
        Assert.Equal(linked, ofAnEntry);
        Assert.Equal(linked, answered);
    }

    // Each field of a recorded entry, changed in turn through the model itself: what the store would be handed.
    [Fact]
    public void Two_recorded_entries_that_differ_in_anything_differ_in_their_links()
    {
        var entry = Entry();
        ControlAuditEntry[] others =
        [
            Entry(id: Guid.Parse("0192f0c1-a2b3-7c4d-8e5f-60718293a4b6")),
            Entry(at: At.AddMilliseconds(1)),
            Entry(actor: Actor.ForLocalOperator("dashboard").Value),
            Entry(actor: Actor.ForAccessToken(new AccessTokenId(Guid.Parse("0192e000-0000-7000-8000-00000000abce")), "dashboard").Value),
            Entry(actor: Actor.ForAccessToken(new AccessTokenId(Guid.Parse("0192e000-0000-7000-8000-00000000abcd")), "dashboard 2").Value),
            Entry(kind: ControlActionKind.OpenEngineUi),
            Entry(target: "Exit 2"),
            Entry(requested: "tokyo"),
            Entry(requested: null),
            Entry(previous: "seattle"),
            Entry(previous: null),
            Entry(outcome: ControlOutcome.Failed),
            Entry(outcome: ControlOutcome.Succeeded),
            Entry(reason: "refused."),
            Entry(reason: null),
        ];

        var links = others.Select(other => AuditLink.Origin.Then(7, other.Content)).Append(AuditLink.Origin.Then(7, entry.Content)).ToList();

        Assert.Equal(links.Count, links.Distinct().Count());
    }

    // ---- the encoding is unambiguous ------------------------------------------------------------------------------

    // Text cannot run into the field after it, and nothing is not the same as an empty text: each field says
    // its own length, so the same characters split differently between two fields are different entries.
    [Fact]
    public void Text_moved_from_one_field_into_the_next_makes_another_link()
    {
        AuditEntryContent[] same =
        [
            First with { ActorName = "ab", Target = "c" },
            First with { ActorName = "a", Target = "bc" },
            First with { ActorName = "abc", Target = string.Empty },
            First with { ActorName = string.Empty, Target = "abc" },
            First with { PreviousValue = "Off", RequestedValue = null, Reason = "Watch" },
            First with { PreviousValue = null, RequestedValue = "Off", Reason = "Watch" },
            First with { PreviousValue = "OffWatch", RequestedValue = null },
            First with { PreviousValue = null, RequestedValue = "OffWatch" },
            First with { PreviousValue = "Off", RequestedValue = string.Empty },
            First with { PreviousValue = "Off", RequestedValue = null },
            First with { PreviousValue = string.Empty, RequestedValue = "Off" },
            First with { PreviousValue = null, RequestedValue = "Off" },
        ];

        var links = same.Select(content => AuditLink.Origin.Then(1, content)).ToList();

        Assert.Equal(links.Count, links.Distinct().Count());
    }

    // The store keeps text as UTF-8, and makes U+FFFD of half a surrogate pair, which is what a text that was
    // cut at its limit can end in. The link is made over the same bytes, so the entry as it was recorded and
    // the entry as the store hands it back have one link.
    [Fact]
    public void Half_a_surrogate_pair_is_linked_as_the_store_keeps_it()
    {
        var cut = "proxy-" + "😀"[0];
        var kept = "proxy-�";

        Assert.Equal(
            AuditLink.Origin.Then(1, First with { RequestedValue = kept }),
            AuditLink.Origin.Then(1, First with { RequestedValue = cut }));
        Assert.NotEqual(
            AuditLink.Origin.Then(1, First with { RequestedValue = "proxy-😀" }),
            AuditLink.Origin.Then(1, First with { RequestedValue = cut }));
    }

    /// <summary>The encoding once more, written the plainest way there is, to hold the model's to it for any entry.</summary>
    private static string LinkByThePlainestWay(byte[] before, long sequence, AuditEntryContent content)
    {
        using var bytes = new MemoryStream();

        void Number(long number)
        {
            Span<byte> eight = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(eight, number);
            bytes.Write(eight);
        }

        void Text(string text)
        {
            var encoded = Encoding.UTF8.GetBytes(text);
            Span<byte> four = stackalloc byte[4];
            BinaryPrimitives.WriteInt32BigEndian(four, encoded.Length);
            bytes.Write(four);
            bytes.Write(encoded);
        }

        void OptionalText(string? text)
        {
            bytes.WriteByte(text is null ? (byte)0 : (byte)1);
            if (text is not null)
            {
                Text(text);
            }
        }

        bytes.Write(before);
        bytes.WriteByte(1);
        Number(sequence);
        bytes.Write(Convert.FromHexString(content.Id.ToString("N")));
        Number(content.OccurredAt);
        Number(content.ActorKind);
        bytes.WriteByte(content.ActorTokenId is null ? (byte)0 : (byte)1);
        if (content.ActorTokenId is { } tokenId)
        {
            bytes.Write(Convert.FromHexString(tokenId.ToString("N")));
        }

        Text(content.ActorName);
        Number(content.Action);
        Text(content.Target);
        OptionalText(content.PreviousValue);
        OptionalText(content.RequestedValue);
        Number(content.Outcome);
        OptionalText(content.Reason);
        return Convert.ToHexStringLower(SHA256.HashData(bytes.ToArray()));
    }

    // Entries of every size the trail records, and larger: an entry at its limits, in text that takes three
    // bytes a character, is several times what is hashed without leaving the stack.
    [Fact]
    public void Entries_of_any_size_are_linked_by_the_one_encoding()
    {
        var made = new Random(20261010);
        string Words(int length, string alphabet) => string.Concat(Enumerable.Range(0, length).Select(_ => alphabet[made.Next(alphabet.Length)]));

        var before = AuditLink.Origin;
        for (var number = 1; number <= 300; number++)
        {
            var alphabet = (number % 3) switch { 0 => "abcdefghij -_.", 1 => "東京大阪名古屋 ✈→", _ => "éßøñ ÆŁ" };
            var atItsLimits = number % 10 == 0;
            var content = new AuditEntryContent(
                Guid.CreateVersion7(At.AddSeconds(number)),
                At.AddSeconds(number).ToUnixTimeMilliseconds() * (number % 7 == 0 ? -1 : 1),
                1 + (number % 2),
                number % 2 == 0 ? Guid.CreateVersion7(At) : null,
                Words(atItsLimits ? ControlAuditConsts.MaxActorNameLength : 1 + made.Next(20), alphabet),
                1 + (number % 6),
                Words(atItsLimits ? ControlAuditConsts.MaxTargetLength : made.Next(30), alphabet),
                number % 4 == 0 ? null : Words(atItsLimits ? ControlAuditConsts.MaxValueLength : made.Next(40), alphabet),
                number % 5 == 0 ? null : Words(atItsLimits ? ControlAuditConsts.MaxValueLength : made.Next(40), alphabet),
                1 + (number % 3),
                number % 3 == 0 ? null : Words(atItsLimits ? ControlAuditConsts.MaxReasonLength : made.Next(120), alphabet));

            var link = before.Then(number, content);

            Assert.Equal(LinkByThePlainestWay(before.ToArray(), number, content), link.ToString());
            before = link;
        }

        // And far beyond anything the trail records: it is still one link, made the same way.
        var huge = First with { Reason = new string('東', 100_000) };
        Assert.Equal(LinkByThePlainestWay(new byte[32], 1, huge), AuditLink.Origin.Then(1, huge).ToString());
    }

    // ---- a link as it is read back ---------------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void What_is_not_thirty_two_bytes_is_no_link(int length)
    {
        var refused = AuditLink.Create(new byte[length]);

        Assert.IsType<InvalidValueError>(refused.Error);
        Assert.Contains($"{length} were given", refused.Error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void A_link_keeps_its_own_bytes()
    {
        var given = Convert.FromHexString(FirstLink);
        var link = AuditLink.Create(given).Value;

        given[0] ^= 0xFF;
        link.ToArray()[1] ^= 0xFF;

        Assert.Equal(FirstLink, link.ToString());
        Assert.False(link.Equals(null));
    }
}
