using System.Data.Common;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence.Configurations;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Platform.Persistence.Repositories;

internal sealed class EfControlAuditRepository(SwitchBoardDbContext dbContext) : IControlAuditRepository
{
    private const string Table = ControlAuditEntryConfiguration.Table;
    private const string Sequence = ControlAuditEntryConfiguration.Sequence;
    private const string OccurredAt = ControlAuditEntryConfiguration.OccurredAt;

    // The two ends of the trail, each found at one end of the index of the entries' numbers and not by reading
    // the table. An entry is given its number in the step that appends it, one more than the last number
    // given, and the last number given is kept in a row of its own, which is where "how many were recorded"
    // comes from once every entry has been dropped. The number of the last entry dropped is read with it,
    // for a store whose row of the last number given says nothing. What is read is read as input: a value
    // that is no number, or no instant, is answered as none.
    private static readonly string Ends =
        $"{AuditChainStore.OldestHeld}, {AuditChainStore.NewestHeld}, {AuditChainStore.LastGiven}, {AuditChainStore.LastDropped}, "
        + $"(SELECT {DirectStatements.AsInstant(OccurredAt)} FROM {Table} WHERE {AuditChainStore.BearsANumber} ORDER BY {Sequence} LIMIT 1)";

    private static readonly string ReadExtent = $"SELECT {Ends}, NULL";

    // The same, and the first entry inside the window. It is looked for from the oldest entry on, in the order
    // of the numbers, and no further than the first that is inside. So the trim asks by the entry's number
    // alone, through the index of the numbers, and the instant has no index: one would be written with every
    // entry that is recorded.
    private static readonly string ReadExtentAndWindow =
        $"SELECT {Ends}, (SELECT {Sequence} FROM {Table} WHERE {OccurredAt} >= @windowStart AND {AuditChainStore.BearsANumber} ORDER BY {Sequence} LIMIT 1)";

    // One statement for the whole set, by a range of the entries' numbers, found through their index. It names
    // the entries by where the trail is to begin, so it drops the same ones however often it runs, and none
    // that was recorded since.
    private const string DropThrough = $"DELETE FROM {Table} WHERE {Sequence} <= @through";

    // SECURITY INVARIANT: an entry is linked to the entry that stands before it, and to no other. Appending is
    // one step under the store's write lock, taken as the step begins: the last number given and the newest
    // link are read, the entry is written once, with the next number and the link made from both, and the row
    // that keeps the last number given is replaced. More than one program appends, the daemon and the command,
    // each on a connection of its own; whichever comes second waits for the first to finish, and then reads
    // the number and the link the first one wrote. There is no entry in the store without its link.
    public async Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(entry);

        // Inside a step the context has open, appending is part of that step, which already holds the lock.
        await using var step = dbContext.Database.CurrentTransaction is null
            ? await dbContext.Database.BeginTransactionAsync(cancellationToken)
            : null;

        var next = await AuditChainStore.NextAsync(dbContext, cancellationToken);

        // The number and the link are the trail's and not the entry's own, so they are set on what the store
        // keeps of the entry, and the store is handed all of it at once.
        var stored = dbContext.ControlAuditEntries.Add(entry);
        stored.Property<long>(ControlAuditEntryConfiguration.SequenceColumn).CurrentValue = next.Sequence;
        stored.Property<byte[]>(ControlAuditEntryConfiguration.LinkColumn).CurrentValue = next.Before.Then(next.Sequence, entry.Content).ToArray();
        await dbContext.SaveChangesAsync(cancellationToken);

        // The entry is written. From here the step is finished whatever the caller does: the number it bears
        // is kept as the last one given only now, so an entry that the store refused has taken none.
        await AuditChainStore.KeepLastGivenAsync(dbContext, next.Sequence, CancellationToken.None);

        if (step is not null)
        {
            await step.CommitAsync(CancellationToken.None);
        }
    }

    public async Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken) =>
        await dbContext.ControlAuditEntries
            .AsNoTracking()
            .OrderByDescending(entry => EF.Property<long>(entry, ControlAuditEntryConfiguration.SequenceColumn))
            .Take(limit)
            .ToListAsync(cancellationToken);

    public async Task<AuditTrailExtent> GetExtentAsync(CancellationToken cancellationToken) =>
        (await dbContext.AskDirectlyAsync(ReadExtent, Read, cancellationToken)).Single().Extent;

    public async Task<Result<long, Error>> TrimAsync(AuditRetention retention, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(retention);

        try
        {
            var windowStart = new SqliteParameter("@windowStart", SqliteType.Integer) { Value = retention.WindowStartsAt(now).ToUnixTimeMilliseconds() };
            var (extent, outsideWindow) = (await dbContext.AskDirectlyAsync(ReadExtentAndWindow, Read, cancellationToken, windowStart)).Single();

            var trim = retention.Decide(extent, outsideWindow);
            if (trim.Count == 0)
            {
                return 0;
            }

            // Decided. From here the step is finished whatever the caller does.
            //
            // SECURITY INVARIANT: trimming leaves the chain of what is kept checkable. The link of the last
            // entry dropped is kept, in the one row that says where that chain starts, and it is replaced in
            // the same step as the entries go: both happen, or neither. A walk along the trail starts from it.
            return await dbContext.InOneStepAsync(
                async () =>
                {
                    await dbContext.ChangeDirectlyAsync(
                        AuditChainStore.KeepLastDropped,
                        CancellationToken.None,
                        new SqliteParameter("@origin", SqliteType.Blob) { Value = AuditLink.Origin.ToArray() },
                        new SqliteParameter("@through", SqliteType.Integer) { Value = trim.DroppedAfter });
                    return await dbContext.ChangeDirectlyAsync(
                        DropThrough, CancellationToken.None, new SqliteParameter("@through", SqliteType.Integer) { Value = trim.DroppedAfter });
                },
                CancellationToken.None);
        }
        catch (SqliteException refused)
        {
            return refused.ToError("The audit trail was not trimmed");
        }
    }

    public async Task<Result<AuditTrailIntegrity, Error>> VerifyAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Where the walk starts, where it must end, and every entry between them are read of one moment:
            // a trim or an append that lands while the trail is being walked does not look like a break.
            return await dbContext.AtOneMomentAsync(
                async () =>
                {
                    var (start, lastNumberGiven) = await AuditChainStore.ReadStartAsync(dbContext, cancellationToken);
                    var walk = new AuditChainWalk(start);
                    var place = start.After;

                    // One pass along the index of the numbers, an entry at a time: the trail is never held in
                    // memory.
                    await dbContext.ReadDirectlyAsync(
                        AuditChainStore.ReadChained,
                        row =>
                        {
                            var entry = AuditChainStore.ReadEntry(row);
                            if (entry.Sequence is not { } sequence)
                            {
                                // SECURITY INVARIANT: every row the trail holds is handed to the walk, and
                                // none is passed over for what stands where its number should. A row that
                                // bears no number an entry can is at no place of the chain: it is handed
                                // over at the place it was met at, as an entry with nothing that can be
                                // read, which ends the walk there.
                                return walk.Take(place + 1, null, null);
                            }

                            place = sequence;
                            return walk.Take(sequence, entry.Content, entry.Link);
                        },
                        cancellationToken);

                    return walk.Conclude(lastNumberGiven);
                },
                cancellationToken);
        }
        catch (SqliteException refused)
        {
            return refused.ToError("The audit trail was not verified");
        }
    }

    // SECURITY INVARIANT: the trail never loses an entry without saying so. What it has dropped is not a count
    // that is kept beside the trail, which a restart or a failure halfway could leave behind the truth: it is
    // read from the numbering of the entries. Entries are numbered from one without a gap and a number is never
    // used twice, and only the oldest are dropped, so the number of the oldest entry held says how many went
    // before it; with none held, the last number given says it.
    private static (AuditTrailExtent Extent, long OutsideWindow) Read(DbDataReader row)
    {
        var (oldest, newest, lastGiven, lastDropped) = (row.ReadNumber(0), row.ReadNumber(1), row.ReadNumber(2), row.ReadNumber(3));
        var (oldestKeptAt, firstInside) = (row.ReadInstant(4), row.ReadNumber(5));

        // Read as input: nothing here is taken to be in range because it came from the store. With none held,
        // the last entry dropped was the last one given, so its number says the same where the row that keeps
        // the last number given does not.
        var recorded = Math.Max(newest ?? Math.Max(lastGiven ?? 0, lastDropped ?? 0), 0);
        var dropped = oldest is { } first ? Math.Clamp(first - 1, 0, recorded) : recorded;

        // From the oldest entry held up to, and not counting, the first inside the window. With none inside,
        // that is every entry held.
        var outsideWindow = Math.Clamp((firstInside ?? recorded + 1) - (dropped + 1), 0, recorded - dropped);

        return (new AuditTrailExtent(recorded, dropped, oldestKeptAt), outsideWindow);
    }
}
