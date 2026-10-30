using System.Data.Common;
using Microsoft.Data.Sqlite;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Persistence.Configurations;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Platform.Persistence.Repositories;

/// <summary>One entry as the store holds it now, which need not be as it was recorded.</summary>
/// <param name="Sequence">Its number; nothing when what the store holds there is no number an entry can bear.</param>
/// <param name="Content">What it says; nothing when what the store holds there cannot be read as an entry.</param>
/// <param name="Link">The link it carries; nothing when what the store holds there is no link.</param>
internal readonly record struct StoredAuditEntry(long? Sequence, AuditEntryContent? Content, AuditLink? Link);

/// <summary>What the entry that is about to be appended is given.</summary>
/// <param name="Sequence">Its number: one more than the last number given.</param>
/// <param name="Before">The link it follows from: that of the entry which stands before it.</param>
internal readonly record struct NextAuditEntry(long Sequence, AuditLink Before);

/// <summary>
/// The store's side of the audit trail's chain: its two ends, each kept in a row of its own, what the next
/// entry is given, and an entry read back for the model to check. What a link is, and what a break is, are
/// the model's.
/// </summary>
/// <remarks>
/// The older end is where the chain of the kept entries starts: the number and the link of the last entry
/// dropped, written by the trim in the step in which entries go. The newer end is the last number given,
/// written by the step that appends. Neither row is there until its end has moved, and what a row does not
/// say is read as nothing dropped, and nothing given.
/// </remarks>
internal static class AuditChainStore
{
    private const string Entries = ControlAuditEntryConfiguration.Table;
    private const string Sequence = ControlAuditEntryConfiguration.Sequence;
    private const string Link = ControlAuditEntryConfiguration.Link;
    private const string Start = AuditChainStartTable.Name;
    private const string End = AuditChainEndTable.Name;
    private const string TheStart = $"FROM {Start} WHERE {AuditChainStartTable.Id} = 1";
    private const string TheEnd = $"FROM {End} WHERE {AuditChainEndTable.Id} = 1";

    private static readonly string EntryLink = DirectStatements.AsLink(Link, AuditLink.Length);

    /// <summary>
    /// Whether a row of the trail bears a number an entry can. The table refuses one that does not; this is for
    /// a row that was written around the table's own checks.
    /// </summary>
    internal static readonly string BearsANumber = DirectStatements.IsNumber(Sequence, atLeast: 1);

    /// <summary>The number of the oldest entry the trail holds: found at one end of the index of the numbers, and not by reading the table.</summary>
    internal static readonly string OldestHeld = $"(SELECT {Sequence} FROM {Entries} WHERE {BearsANumber} ORDER BY {Sequence} LIMIT 1)";

    /// <summary>The number of the newest entry the trail holds: found at the other end of that index.</summary>
    internal static readonly string NewestHeld = $"(SELECT {Sequence} FROM {Entries} WHERE {BearsANumber} ORDER BY {Sequence} DESC LIMIT 1)";

    /// <summary>The last number given, as the row of the chain's newer end says it, read as input.</summary>
    internal static readonly string LastGiven = $"(SELECT {DirectStatements.AsNumber(AuditChainEndTable.Sequence, atLeast: 1)} {TheEnd})";

    /// <summary>The number of the last entry dropped, as the row of the chain's older end says it, read as input.</summary>
    internal static readonly string LastDropped = $"(SELECT {DirectStatements.AsNumber(AuditChainStartTable.Sequence, atLeast: 1)} {TheStart})";

    // The link that entry carried, as the same row says it, read as input.
    private static readonly string LinkOfLastDropped = $"(SELECT {DirectStatements.AsLink(AuditChainStartTable.Link, AuditLink.Length)} {TheStart})";

    // Everything the step that appends reads, in one statement: the last number given; the number of the newest
    // entry held and of the last one dropped, which say it where the row that should does not; and the link the
    // new entry follows from, which is the newest entry's or, with none held, the last dropped one's. Each is
    // found through a key or at the end of the index of the numbers, and read as input.
    private static readonly string ReadNext =
        $"SELECT {LastGiven}, {NewestHeld}, {LastDropped}, "
        + $"(SELECT {EntryLink} FROM {Entries} WHERE {BearsANumber} ORDER BY {Sequence} DESC LIMIT 1), "
        + LinkOfLastDropped;

    // Where the chain of the kept entries starts, and the last number given, which the newest entry bears
    // unless the newest were taken out.
    private static readonly string ReadStart = $"SELECT {LastDropped}, {LinkOfLastDropped}, {LastGiven}";

    /// <summary>
    /// Every row the trail holds with what its link is made over, in the order of the numbers: one pass along
    /// their index. The number is read as input like the rest, so a row that bears none is still handed over.
    /// </summary>
    internal static readonly string ReadChained =
        $"SELECT {DirectStatements.AsNumber(Sequence, atLeast: 1)}, {ControlAuditEntryConfiguration.Content}, {Link} FROM {Entries} ORDER BY {Sequence}";

    /// <summary>
    /// Replaces the one row that says where the chain of the kept entries starts, with the newest entry that
    /// is about to be dropped: its number, and its link as it stands. One statement, whether the row is there
    /// yet or not, and none at all when no entry is about to go. An entry whose link is no link passes the
    /// origin on, as it does to the entry recorded after it.
    /// </summary>
    internal static readonly string KeepLastDropped =
        $"INSERT INTO {Start} ({AuditChainStartTable.Id}, {AuditChainStartTable.Sequence}, {AuditChainStartTable.Link}) "
        + $"SELECT 1, {Sequence}, COALESCE({EntryLink}, @origin) FROM {Entries} "
        + $"WHERE {Sequence} <= @through AND {BearsANumber} ORDER BY {Sequence} DESC LIMIT 1 "
        + $"ON CONFLICT ({AuditChainStartTable.Id}) DO UPDATE SET "
        + $"{AuditChainStartTable.Sequence} = excluded.{AuditChainStartTable.Sequence}, {AuditChainStartTable.Link} = excluded.{AuditChainStartTable.Link}";

    // One statement, whether the row is there yet or not.
    private const string KeepLastGiven =
        $"INSERT INTO {End} ({AuditChainEndTable.Id}, {AuditChainEndTable.Sequence}) VALUES (1, @sequence) "
        + $"ON CONFLICT ({AuditChainEndTable.Id}) DO UPDATE SET {AuditChainEndTable.Sequence} = excluded.{AuditChainEndTable.Sequence}";

    /// <summary>
    /// What the entry that is about to be appended is given: its number, and the link it follows from, which is
    /// that of the newest entry the trail holds or, when it holds none, of the last it dropped. It is asked
    /// inside the step that appends, under the store's write lock, so nothing is appended between the reading
    /// and the writing.
    /// </summary>
    // SECURITY INVARIANT: an entry's number is one more than the last number given, and no number is given
    // twice: not after a trim that left the trail empty, and not after the newest entries were taken out
    // around the commands, whose numbers stay missing and so show. The store generates none of it. The last
    // number given is kept in a row of its own, and what that row says is input like everything else in the
    // store: where it says less than the newest entry held or the last one dropped, or nothing that can be
    // read, the number is one more than the greatest the store shows anywhere. A row written around the
    // commands neither stops an entry from being recorded nor has a number given again.
    public static async Task<NextAuditEntry> NextAsync(SwitchBoardDbContext dbContext, CancellationToken cancellationToken) =>
        (await dbContext.AskDirectlyAsync(
            ReadNext,
            row =>
            {
                var (lastGiven, newestHeld, lastDropped) = (row.ReadNumber(0), row.ReadNumber(1), row.ReadNumber(2));

                // Each was read as a number that another can follow, so there is one more.
                var sequence = Math.Max(lastGiven ?? 0, Math.Max(newestHeld ?? 0, lastDropped ?? 0)) + 1;

                // An entry whose link is no link passes the origin on: the chain is taken up again after it,
                // and the entry itself is where a walk ends.
                var before = (newestHeld is null ? row.ReadLink(4) : row.ReadLink(3)) ?? AuditLink.Origin;
                return new NextAuditEntry(sequence, before);
            },
            cancellationToken)).Single();

    /// <summary>
    /// Replaces the one row that says where the chain ends, with the number the entry that was just written
    /// bears. Whoever calls is inside the step that wrote the entry: both are written, or neither.
    /// </summary>
    public static Task KeepLastGivenAsync(SwitchBoardDbContext dbContext, long sequence, CancellationToken cancellationToken) =>
        dbContext.ChangeDirectlyAsync(KeepLastGiven, cancellationToken, new SqliteParameter("@sequence", SqliteType.Integer) { Value = sequence });

    /// <summary>
    /// Where a walk along the trail starts, and the last number given. A store that does not say that it has
    /// dropped an entry has dropped none: it is walked from before its first entry, so that entries which went
    /// without the store saying so are found missing. Where what it says of the link is no link, the walk
    /// starts from the origin.
    /// </summary>
    public static async Task<(AuditChainStart Start, long? LastNumberGiven)> ReadStartAsync(SwitchBoardDbContext dbContext, CancellationToken cancellationToken) =>
        (await dbContext.AskDirectlyAsync(
            ReadStart,
            row => (new AuditChainStart(row.ReadNumber(0) ?? 0, row.ReadLink(1) ?? AuditLink.Origin), row.ReadNumber(2)),
            cancellationToken)).Single();

    /// <summary>One entry as the store holds it, read as input: nothing of it is taken to be what was recorded.</summary>
    // SECURITY INVARIANT: what is read back from the store is input. A column that does not hold the kind of
    // value an entry has there, or a text longer than the trail ever records, makes the entry one that cannot
    // be read, which the walk finds as a break; it neither stops the walk nor is it converted into a value the
    // column does not say. The entry's number and its link are read the same way, though the table refuses
    // what cannot be either: whoever can write the file can write around the table.
    public static StoredAuditEntry ReadEntry(DbDataReader row) => new(row.ReadNumber(0), ReadContent(row), ToLink(row.GetValue(15)));

    public static AuditLink? ReadLink(this DbDataReader row, int column) => ToLink(row.GetValue(column));

    private static AuditLink? ToLink(object stored) =>
        stored is byte[] bytes && AuditLink.Create(bytes).TryGetValue(out var link) ? link : null;

    private static AuditEntryContent? ReadContent(DbDataReader row)
    {
        if (!TryIdentifier(row.GetValue(1), out var id)
            || row.GetValue(2) is not long occurredAt
            || row.GetValue(3) is not long actorKind
            || !TryOptionalIdentifier(row.GetValue(4), out var actorTokenId)
            || !TryText(row.GetValue(5), ControlAuditConsts.MaxActorNameLength, out var actorName)
            || row.GetValue(6) is not long action
            || !TryText(row.GetValue(7), ControlAuditConsts.MaxTargetLength, out var target)
            || !TryOptionalText(row.GetValue(8), ControlAuditConsts.MaxValueLength, out var previousValue)
            || !TryOptionalText(row.GetValue(9), ControlAuditConsts.MaxValueLength, out var requestedValue)
            || row.GetValue(10) is not long outcome
            || !TryOptionalText(row.GetValue(11), ControlAuditConsts.MaxReasonLength, out var reason)
            || !TryOptionalIdentifier(row.GetValue(12), out var requestId)
            || !TryOptionalIdentifier(row.GetValue(13), out var operationId)
            || row.GetValue(14) is not long encodingVersion
            || encodingVersion is < 1 or > 2)
        {
            return null;
        }

        var content = new AuditEntryContent(id, occurredAt, actorKind, actorTokenId, actorName, action, target,
            previousValue, requestedValue, outcome, reason, requestId, operationId, (int)encodingVersion);
        return content.HasReadableEncoding() ? content : null;
    }

    private static bool TryIdentifier(object stored, out Guid identifier)
    {
        identifier = default;
        return stored is string text && Guid.TryParse(text, out identifier);
    }

    private static bool TryOptionalIdentifier(object stored, out Guid? identifier)
    {
        identifier = null;
        if (stored is DBNull)
        {
            return true;
        }

        if (!TryIdentifier(stored, out var present))
        {
            return false;
        }

        identifier = present;
        return true;
    }

    private static bool TryText(object stored, int longest, out string text)
    {
        text = string.Empty;
        if (stored is not string held || held.Length > longest)
        {
            return false;
        }

        text = held;
        return true;
    }

    private static bool TryOptionalText(object stored, int longest, out string? text)
    {
        text = null;
        if (stored is DBNull)
        {
            return true;
        }

        if (!TryText(stored, longest, out var present))
        {
            return false;
        }

        text = present;
        return true;
    }
}
