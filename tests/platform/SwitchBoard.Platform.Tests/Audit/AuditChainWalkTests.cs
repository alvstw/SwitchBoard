using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Audit;

/// <summary>
/// The rule that checks the chain: a walk along the trail, oldest entry first, that says the trail is intact or
/// names the first place it is not and what kind of break it is. The trail is made here as the store would hold
/// it, and then changed the way someone who writes the store around the model could change it.
/// </summary>
public sealed class AuditChainWalkTests
{
    /// <summary>An entry as the store holds it: its number, what it says, and the link it carries.</summary>
    private sealed record Held(long Sequence, AuditEntryContent? Content, AuditLink? Link);

    /// <summary>Made-up content in the shapes real entries have: by a token or by the operator, done, refused, or failed.</summary>
    private static AuditEntryContent Content(long number) => new(
        Id: new Guid((int)number, 0x0192, 0x7000, 0x80, 0, 0, 0, 0, 0, 0, (byte)(number % 251)),
        OccurredAt: 1_791_619_200_000 + (number * 1_000),
        ActorKind: number % 3 == 1 ? 2 : 1,
        ActorTokenId: number % 3 == 1 ? null : new Guid(7, 0x0192, 0x7000, 0x80, 0, 0, 0, 0, 0, 0, (byte)(number % 3)),
        ActorName: number % 3 == 1 ? "operator" : $"dashboard-{number % 3}",
        Action: 1 + (number % 6),
        Target: number % 2 == 0 ? "Exit" : "recovery mode",
        PreviousValue: number % 4 == 0 ? null : $"proxy-{number - 1}",
        RequestedValue: number % 5 == 0 ? null : $"proxy-{number}",
        Outcome: number % 5 == 3 ? 2 : 1,
        Reason: number % 5 == 3 ? $"'proxy-{number}' is not a member of proxy group 'Exit'." : null);

    /// <summary>A trail as it was recorded: entries numbered from the one after the start, each linked to the one before.</summary>
    private static List<Held> Trail(int count, AuditChainStart? start = null)
    {
        start ??= AuditChainStart.OfTheWholeTrail;
        var held = new List<Held>(count);
        var before = start.Link;
        for (var sequence = start.After + 1; sequence <= start.After + count; sequence++)
        {
            var content = Content(sequence);
            before = before.Then(sequence, content);
            held.Add(new Held(sequence, content, before));
        }

        return held;
    }

    /// <summary>Walks what the store holds, as the store hands it over: until the walk says it need not go on.</summary>
    private static (AuditTrailIntegrity Found, int Taken) Walk(IReadOnlyList<Held> held, AuditChainStart? start = null, long? lastNumberGiven = null, bool givenTheLast = true)
    {
        var walk = new AuditChainWalk(start ?? AuditChainStart.OfTheWholeTrail);
        var taken = 0;
        foreach (var entry in held)
        {
            taken++;
            if (!walk.Take(entry.Sequence, entry.Content, entry.Link))
            {
                break;
            }
        }

        long? newest = held.Count == 0 ? null : held.Max(entry => entry.Sequence);
        return (walk.Conclude(givenTheLast ? lastNumberGiven ?? newest : null), taken);
    }

    private static AuditTrailIntegrity Broken(long checkedBefore, long sequence, AuditBreakKind kind) => new(checkedBefore, new AuditBreak(sequence, kind));

    private static AuditLink SomeOtherLink(int seed) => AuditLink.Origin.Then(-seed, Content(seed));

    private static void Swap(List<Held> held, int first, int second) =>
        (held[first], held[second]) = (held[second] with { Sequence = held[first].Sequence }, held[first] with { Sequence = held[second].Sequence });

    // ---- intact ---------------------------------------------------------------------------------------------------

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(57)]
    [InlineData(1_000)]
    public void A_trail_as_it_was_recorded_is_intact_and_every_entry_was_checked(int count)
    {
        var (found, taken) = Walk(Trail(count));

        Assert.True(found.Intact);
        Assert.Equal(new AuditTrailIntegrity(count, null), found);
        Assert.Equal(count, taken);
    }

    [Fact]
    public void A_trail_that_was_never_written_to_is_intact_whether_the_store_knows_a_last_number_or_not()
    {
        Assert.Equal(new AuditTrailIntegrity(0, null), new AuditChainWalk(AuditChainStart.OfTheWholeTrail).Conclude(null));
        Assert.Equal(new AuditTrailIntegrity(0, null), new AuditChainWalk(AuditChainStart.OfTheWholeTrail).Conclude(0));
    }

    // After a trim the walk starts from the link of the last entry dropped, and the oldest entry held is
    // checked against it like any other.
    [Fact]
    public void What_is_left_after_the_oldest_were_dropped_is_checked_from_the_link_of_the_last_one_dropped()
    {
        var recorded = Trail(40);
        var start = new AuditChainStart(25, recorded[24].Link!);
        var kept = recorded.Skip(25).ToList();

        Assert.Equal(new AuditTrailIntegrity(15, null), Walk(kept, start).Found);

        // From any other link the oldest entry held does not follow, and neither does it from the right link
        // of another place.
        Assert.False(Walk(kept, new AuditChainStart(25, recorded[23].Link!)).Found.Intact);
        Assert.False(Walk(kept, new AuditChainStart(25, AuditLink.Origin)).Found.Intact);
        Assert.Equal(Broken(0, 25, AuditBreakKind.Removed), Walk(kept, new AuditChainStart(24, recorded[23].Link!)).Found);
    }

    [Fact]
    public void A_trail_that_dropped_everything_it_held_is_intact_and_the_next_entry_follows_from_the_last_one_dropped()
    {
        var recorded = Trail(9);
        var start = new AuditChainStart(9, recorded[^1].Link!);

        Assert.Equal(new AuditTrailIntegrity(0, null), Walk([], start, lastNumberGiven: 9).Found);
        Assert.Equal(new AuditTrailIntegrity(3, null), Walk(Trail(3, start), start).Found);
    }

    // ---- altered --------------------------------------------------------------------------------------------------

    public static TheoryData<string, Func<AuditEntryContent, AuditEntryContent>> Edits => new()
    {
        { "the id", content => content with { Id = Guid.NewGuid() } },
        { "the instant", content => content with { OccurredAt = content.OccurredAt - 86_400_000 } },
        { "the actor's kind", content => content with { ActorKind = 3 - content.ActorKind } },
        { "the actor's token", content => content with { ActorTokenId = content.ActorTokenId is null ? Guid.NewGuid() : null } },
        { "the actor's name", content => content with { ActorName = "someone else" } },
        { "the action", content => content with { Action = content.Action + 1 } },
        { "the target", content => content with { Target = content.Target + " " } },
        { "the previous value", content => content with { PreviousValue = content.PreviousValue is null ? string.Empty : null } },
        { "the requested value", content => content with { RequestedValue = "DIRECT" } },
        { "the outcome", content => content with { Outcome = 1 + (content.Outcome % 3) } },
        { "the reason", content => content with { Reason = content.Reason is null ? "No reason was recorded." : null } },
    };

    // SECURITY INVARIANT: an entry whose content was changed shows, whichever field it was. Its link is still
    // the one the entry after it was chained from, which is how it is known to be the content that changed.
    [Theory]
    [MemberData(nameof(Edits))]
    public void An_entry_that_was_edited_is_named_as_altered_whichever_field_it_was(string edited, Func<AuditEntryContent, AuditEntryContent> edit)
    {
        foreach (var at in new[] { 0, 1, 11, 28, 29 })
        {
            var held = Trail(30);
            held[at] = held[at] with { Content = edit(held[at].Content!.Value) };

            var (found, taken) = Walk(held);

            Assert.True(Broken(at, at + 1, AuditBreakKind.Altered) == found, $"With {edited} of entry {at + 1} edited: {found}.");

            // It reads one entry past the one that does not match, to learn which kind it is, and no further.
            Assert.Equal(Math.Min(at + 2, 30), taken);
        }
    }

    [Fact]
    public void An_entry_whose_content_cannot_be_read_any_more_is_altered()
    {
        var held = Trail(10);
        held[4] = held[4] with { Content = null };

        Assert.Equal(Broken(4, 5, AuditBreakKind.Altered), Walk(held).Found);

        held = Trail(10);
        held[9] = held[9] with { Content = null };
        Assert.Equal(Broken(9, 10, AuditBreakKind.Altered), Walk(held).Found);
    }

    // The walk ends at the first break. What follows it is not looked at, and is not vouched for.
    [Fact]
    public void Only_the_first_break_is_named_and_the_entries_before_it_are_counted()
    {
        var held = Trail(50);
        held[20] = held[20] with { Content = held[20].Content!.Value with { Target = "edited" } };
        held[35] = held[35] with { Content = held[35].Content!.Value with { Target = "edited too" } };
        held.RemoveAt(40);

        var (found, taken) = Walk(held);

        Assert.Equal(Broken(20, 21, AuditBreakKind.Altered), found);
        Assert.Equal(22, taken);
    }

    // ---- removed --------------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: an entry that was taken out shows, wherever it stood: between two entries, at the
    // beginning of what is kept, and at the end, where only the last number the store gave still says so.
    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 1)]
    [InlineData(15, 1)]
    [InlineData(29, 1)]
    [InlineData(15, 3)]
    [InlineData(1, 5)]
    public void A_number_that_is_missing_is_named_as_removed_at_the_first_missing_number(int first, int count)
    {
        var held = Trail(30);
        held.RemoveRange(first - 1, count);

        var (found, taken) = Walk(held);

        Assert.Equal(Broken(first - 1, first, AuditBreakKind.Removed), found);
        Assert.Equal(first, taken);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(30)]
    public void The_newest_entries_taken_out_show_by_the_last_number_the_store_gave(int count)
    {
        var held = Trail(30);
        held.RemoveRange(30 - count, count);

        Assert.Equal(Broken(30 - count, 31 - count, AuditBreakKind.Removed), Walk(held, lastNumberGiven: 30).Found);

        // A store that no longer says what the last number was has nothing to show it by: no entry follows them.
        Assert.Equal(new AuditTrailIntegrity(30 - count, null), Walk(held, givenTheLast: false).Found);

        // And a last number that is lower than the newest entry is not followed into saying anything.
        Assert.Equal(new AuditTrailIntegrity(30 - count, null), Walk(held, lastNumberGiven: 3 - count).Found);
    }

    [Fact]
    public void Entries_missing_between_the_last_one_dropped_and_the_oldest_held_are_removed_too()
    {
        var recorded = Trail(20);
        var start = new AuditChainStart(10, recorded[9].Link!);

        Assert.Equal(Broken(0, 11, AuditBreakKind.Removed), Walk(recorded.Skip(12).ToList(), start).Found);
        Assert.Equal(Broken(0, 11, AuditBreakKind.Removed), Walk([], start, lastNumberGiven: 20).Found);
    }

    // ---- reordered or replaced ------------------------------------------------------------------------------------

    // SECURITY INVARIANT: two entries that stand in each other's place show. Each still matches its own link,
    // so nothing about either alone is wrong; what is wrong is that neither follows from the entry before it.
    [Theory]
    [InlineData(0, 1)]
    [InlineData(9, 10)]
    [InlineData(3, 17)]
    [InlineData(28, 29)]
    [InlineData(0, 29)]
    public void Two_entries_in_each_others_place_are_named_as_reordered_or_replaced_at_the_first_of_them(int first, int second)
    {
        var held = Trail(30);
        Swap(held, first, second);

        Assert.Equal(Broken(first, first + 1, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);
    }

    [Fact]
    public void An_entry_without_a_link_is_reordered_or_replaced_wherever_it_stands()
    {
        foreach (var at in new[] { 0, 14, 29 })
        {
            var held = Trail(30);
            held[at] = held[at] with { Link = null };

            var (found, taken) = Walk(held);

            Assert.Equal(Broken(at, at + 1, AuditBreakKind.ReorderedOrReplaced), found);
            Assert.Equal(at + 1, taken);
        }
    }

    // An entry put in by something that did not make the chain: with a link of its own invention, or with the
    // link of another entry.
    [Fact]
    public void An_entry_with_a_link_that_is_not_the_chains_is_reordered_or_replaced()
    {
        var held = Trail(30);
        held[12] = new Held(13, Content(900), SomeOtherLink(1));
        Assert.Equal(Broken(12, 13, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);

        held = Trail(30);
        held[12] = held[12] with { Link = held[20].Link };
        Assert.Equal(Broken(12, 13, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);

        // Put in between two entries, with the numbers after it moved up to make room.
        held = Trail(30);
        held.Insert(12, new Held(13, Content(900), SomeOtherLink(2)));
        for (var index = 13; index < held.Count; index++)
        {
            held[index] = held[index] with { Sequence = held[index].Sequence + 1 };
        }

        Assert.Equal(Broken(12, 13, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);
    }

    // The contents of two neighbours exchanged, each keeping its link: neither is where it was recorded.
    [Fact]
    public void Two_neighbours_whose_contents_were_exchanged_are_reordered()
    {
        var held = Trail(30);
        (held[7], held[8]) = (held[7] with { Content = held[8].Content }, held[8] with { Content = held[7].Content });

        Assert.Equal(Broken(7, 8, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);
    }

    [Fact]
    public void An_entry_that_stands_where_the_trail_says_it_dropped_everything_is_not_at_its_place()
    {
        var recorded = Trail(20);
        var start = new AuditChainStart(10, recorded[9].Link!);

        Assert.Equal(Broken(0, 8, AuditBreakKind.ReorderedOrReplaced), Walk(recorded.Skip(7).ToList(), start).Found);
        Assert.Equal(Broken(0, 10, AuditBreakKind.ReorderedOrReplaced), Walk(recorded.Skip(9).ToList(), start).Found);
    }

    // What one entry after the break can and cannot say. The place is right in each case; the kind is the best
    // that the entries themselves give.
    [Fact]
    public void What_tells_altered_from_replaced_is_the_entry_after_it()
    {
        // The newest entry, edited: nothing follows it, and nothing says that its link is not its own.
        var held = Trail(10);
        held[9] = held[9] with { Content = Content(500) };
        Assert.Equal(Broken(9, 10, AuditBreakKind.Altered), Walk(held).Found);

        // The newest entry, replaced whole by one with a link that is not the chain's: it is the same finding.
        held[9] = new Held(10, Content(500), SomeOtherLink(3));
        Assert.Equal(Broken(9, 10, AuditBreakKind.Altered), Walk(held).Found);

        // Two entries in a row edited: the second no longer says that the first one's link is the chain's.
        held = Trail(10);
        held[4] = held[4] with { Content = Content(501) };
        held[5] = held[5] with { Content = Content(502) };
        Assert.Equal(Broken(4, 5, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);

        // An entry edited and the one after it taken out.
        held = Trail(10);
        held[4] = held[4] with { Content = Content(501) };
        held.RemoveAt(5);
        Assert.Equal(Broken(4, 5, AuditBreakKind.ReorderedOrReplaced), Walk(held).Found);

        // The link of the last entry dropped, changed where it is kept: the oldest entry held no longer follows
        // from it, though nothing of that entry was touched.
        var recorded = Trail(20);
        Assert.Equal(
            Broken(0, 11, AuditBreakKind.Altered),
            Walk(recorded.Skip(10).ToList(), new AuditChainStart(10, SomeOtherLink(4))).Found);
    }

    // ---- the walk itself ------------------------------------------------------------------------------------------

    [Fact]
    public void Once_it_has_ended_the_walk_takes_nothing_more_and_its_answer_stays()
    {
        var held = Trail(10);
        var walk = new AuditChainWalk(AuditChainStart.OfTheWholeTrail);
        Assert.True(walk.Take(1, held[0].Content, held[0].Link));
        Assert.False(walk.Take(3, held[2].Content, held[2].Link));

        Assert.False(walk.Take(2, held[1].Content, held[1].Link));
        Assert.False(walk.Take(3, held[2].Content, held[2].Link));

        var found = walk.Conclude(10);
        Assert.Equal(Broken(1, 2, AuditBreakKind.Removed), found);
        Assert.Equal(found, walk.Conclude(null));
    }

    [Fact]
    public void A_break_says_what_it_was_found_to_be()
    {
        Assert.Equal("what the entry says does not match the link it carries", new AuditBreak(5, AuditBreakKind.Altered).Meaning);
        Assert.Equal("the number is missing from the trail", new AuditBreak(5, AuditBreakKind.Removed).Meaning);
        Assert.StartsWith("the entry carries no link, or one that does not follow", new AuditBreak(5, AuditBreakKind.ReorderedOrReplaced).Meaning, StringComparison.Ordinal);

        // The kinds are named in the API and on the command line by these names, and are not renumbered.
        Assert.Equal(
            [("Altered", 1), ("Removed", 2), ("ReorderedOrReplaced", 3)],
            Enum.GetValues<AuditBreakKind>().Select(kind => (kind.ToString(), (int)kind)));
    }
}
