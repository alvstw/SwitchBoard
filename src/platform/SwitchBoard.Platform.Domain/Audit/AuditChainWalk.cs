using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// One walk along the audit trail, from the oldest entry it holds to the newest, making every link again. It is
/// handed the entries one at a time, in the order of their numbers, and keeps nothing of them but the link of
/// the last: a trail of any length is checked in the room one entry takes. It ends at the first entry that does
/// not follow, and says where that is and what kind of break it is.
/// </summary>
/// <remarks>
/// It reads no clock and no store. What it is handed is what the store holds now, which need not be what was
/// recorded: content that could not be read, and a link that is none, are handed to it as nothing.
/// </remarks>
public sealed class AuditChainWalk
{
    private long _expected;
    private AuditLink _before;
    private long _followed;
    private Unmatched? _unmatched;
    private AuditBreak? _break;

    /// <param name="start">Where the chain of what the trail holds starts: the last entry it dropped.</param>
    public AuditChainWalk(AuditChainStart start)
    {
        ArgumentNullException.ThrowIfNull(start);

        _expected = start.After + 1;
        _before = start.Link;
    }

    /// <summary>
    /// Takes the next entry the trail holds. Answers whether the walk goes on: once it has answered that it does
    /// not, the first break is known and nothing more needs to be read.
    /// </summary>
    /// <param name="sequence">The entry's number.</param>
    /// <param name="content">What the entry says; nothing when the store holds something there that cannot be read as an entry.</param>
    /// <param name="link">The link the entry carries; nothing when it carries none.</param>
    // SECURITY INVARIANT: an entry that was changed, taken out, put in, or moved is found, and the first such
    // place is named with its kind. There is one link to an entry, so that its content does not match its link
    // and that its link does not follow from the one before are the same finding. What tells them apart is the
    // entry after it: it was chained from the link this entry carried when it was recorded.
    public bool Take(long sequence, AuditEntryContent? content, AuditLink? link)
    {
        if (_break is not null)
        {
            return false;
        }

        // SECURITY INVARIANT: unknown encodings and malformed correlation are unreadable evidence,
        // never reinterpreted as a legacy entry or allowed to throw out of a chain verification.
        if (content is { } encoded && !encoded.HasReadableEncoding())
        {
            content = null;
        }

        if (_unmatched is { } doubted)
        {
            // The entry before did not match. If this one follows from the link that one carries, that link is
            // the one the chain was made with, and it is that entry's content which was changed. If not, the
            // entry before is not the one that was recorded there.
            var vouchedFor = sequence == doubted.Sequence + 1
                && content is { } following
                && link is not null
                && doubted.Link.Then(sequence, following).Equals(link);
            return Ends(doubted.Sequence, vouchedFor ? AuditBreakKind.Altered : AuditBreakKind.ReorderedOrReplaced);
        }

        if (sequence > _expected)
        {
            return Ends(_expected, AuditBreakKind.Removed);
        }

        if (sequence < _expected)
        {
            // An entry stands where the trail says it has dropped everything, or the entries did not come in
            // the order of their numbers. Either way it is not at its place.
            return Ends(sequence, AuditBreakKind.ReorderedOrReplaced);
        }

        if (link is null)
        {
            // Something that did not make the chain put it there.
            return Ends(sequence, AuditBreakKind.ReorderedOrReplaced);
        }

        if (content is { } read && _before.Then(sequence, read).Equals(link))
        {
            _followed++;
            _before = link;
            _expected = sequence + 1;
            return true;
        }

        _unmatched = new Unmatched(sequence, link);
        return true;
    }

    /// <summary>Ends the walk, when the trail has no more entries or the walk said it would not go on.</summary>
    /// <param name="lastNumberGiven">
    /// The last number the store gave an entry, where the store knows it. The newest entry bears it, unless the
    /// newest entries were taken out; nothing else shows that, because no entry follows them.
    /// </param>
    public AuditTrailIntegrity Conclude(long? lastNumberGiven)
    {
        if (_break is null && _unmatched is { } doubted)
        {
            // The newest entry, with a link and nothing after it to say that the link is not its own.
            Ends(doubted.Sequence, AuditBreakKind.Altered);
        }

        if (_break is null && lastNumberGiven >= _expected)
        {
            Ends(_expected, AuditBreakKind.Removed);
        }

        return new AuditTrailIntegrity(_followed, _break);
    }

    private bool Ends(long sequence, AuditBreakKind kind)
    {
        _break = new AuditBreak(sequence, kind);
        _unmatched = null;
        return false;
    }

    /// <summary>An entry whose content and link did not give each other, until the entry after it says which of the two it is.</summary>
    private readonly record struct Unmatched(long Sequence, AuditLink Link);
}
