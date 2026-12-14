using System.Runtime.CompilerServices;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Persistence;

public sealed class SqliteControlAuditRepository : IControlAuditRepository
{
    private const string SelectEntries = """
        SELECT id, sequence, occurred_at_utc, actor, action_kind, target, succeeded, detail, previous_digest, entry_digest
        FROM audit_entries
        """;

    private const int DefaultMaxRows = 50_000;
    private readonly IStorageLocation _location;
    private readonly TimeProvider _clock;
    private readonly int _maxRows;
    private readonly TimeSpan _retention;
    private readonly TimeSpan _floor;

    public SqliteControlAuditRepository(IStorageLocation location, TimeProvider clock)
        : this(location, clock, DefaultMaxRows)
    {
    }

    internal SqliteControlAuditRepository(
        IStorageLocation location, TimeProvider clock, int maxRows = DefaultMaxRows, TimeSpan? retention = null, TimeSpan? floor = null)
    {
        _location = location;
        _clock = clock;
        _maxRows = maxRows;
        _retention = retention ?? TimeSpan.FromDays(90);
        _floor = floor ?? TimeSpan.FromDays(7);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_maxRows);
        ArgumentOutOfRangeException.ThrowIfLessThan(_floor, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(_retention, _floor);
    }

    public ValueTask<Result<(long Sequence, AuditDigest Digest)>> GetTipAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(_location, cancellationToken, db =>
        {
            var state = State(db);
            return (state.TipSequence, state.TipDigest);
        });

    public ValueTask<Result<AuditStoreState>> GetStateAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(_location, cancellationToken, State);

    public ValueTask<UnitResult> AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(_location, cancellationToken, db =>
        {
            // SECURITY INVARIANT: PRES-AUDIT-CHAIN
            // Check the head under the same write lock as the insert, tip advance and trim.
            var state = State(db);
            if (state.TipSequence == long.MaxValue || entry.Sequence != state.TipSequence + 1 ||
                entry.PreviousDigest != state.TipDigest)
            {
                throw new StoreException(new ConflictError("The audit entry does not extend the current tip."));
            }

            if (!entry.VerifyDigest())
            {
                throw new StoreException(new InvalidValueError("The audit entry digest is invalid."));
            }

            using var insert = db.Prepare("""
                INSERT INTO audit_entries (id, sequence, occurred_at_utc, actor, action_kind, target, succeeded,
                                           detail, previous_digest, entry_digest)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
                """);
            insert.Bind(1, entry.Id.ToString());
            insert.Bind(2, entry.Sequence);
            insert.BindUtc(3, entry.OccurredAtUtc);
            insert.Bind(4, entry.Actor);
            insert.Bind(5, (int)entry.ActionKind);
            insert.Bind(6, entry.Target);
            insert.Bind(7, entry.Succeeded ? 1 : 0);
            insert.Bind(8, entry.Detail);
            insert.Bind(9, entry.PreviousDigest.Value);
            insert.Bind(10, entry.EntryDigest.Value);
            insert.Execute();

            using var advance = db.Prepare("UPDATE audit_state SET tip_sequence = ?1, tip_digest = ?2 WHERE id = 1;");
            advance.Bind(1, entry.Sequence);
            advance.Bind(2, entry.EntryDigest.Value);
            advance.Execute();
            Trim(db, _clock.GetUtcNow(), entry.Sequence, state.LastDroppedSequence ?? 0, state.LastAnchoredSequence);
        });

    public ValueTask<UnitResult> RecordAnchoredSequenceAsync(long anchoredSequence, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(_location, cancellationToken, db =>
        {
            if (anchoredSequence < 0)
            {
                throw new StoreException(new InvalidValueError("Anchored sequence must be nonnegative."));
            }

            var state = State(db);
            var bounded = Math.Min(anchoredSequence, state.TipSequence);
            if (state.LastAnchoredSequence is { } existing && existing >= bounded)
            {
                return;
            }

            using var update = db.Prepare("UPDATE audit_state SET last_anchored_sequence = ?1 WHERE id = 1;");
            update.Bind(1, bounded);
            update.Execute();
        });

    public ValueTask<Result<IReadOnlyList<ControlAuditEntry>>> QueryAsync(
        long afterSequence, int limit, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyList<ControlAuditEntry>>(_location, cancellationToken, db =>
        {
            if (afterSequence < 0 || limit is < 1 or > 500)
            {
                throw new StoreException(new InvalidValueError("Expected a nonnegative sequence and a limit of 1 to 500."));
            }

            using var rows = db.Prepare(SelectEntries + " WHERE sequence > ?1 ORDER BY sequence LIMIT ?2;");
            rows.Bind(1, afterSequence);
            rows.Bind(2, limit);
            var entries = new List<ControlAuditEntry>();
            while (rows.Read())
            {
                entries.Add(Rehydrate(rows));
            }

            return entries;
        });

    public async IAsyncEnumerable<Result<ControlAuditEntry>> StreamOrderedAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.Yield();
        var opened = SqliteStoreConnection.Open(_location, cancellationToken);
        if (opened.IsFailure)
        {
            yield return opened.Error;
            yield break;
        }

        using var db = opened.Value;
        var prepared = SqliteStoreConnection.Try(() => db.Prepare(SelectEntries + " ORDER BY sequence;"));
        if (prepared.IsFailure)
        {
            yield return prepared.Error;
            yield break;
        }

        using var rows = prepared.Value;
        while (true)
        {
            var next = SqliteStoreConnection.Try(() => rows.Read() ? Rehydrate(rows) : null);
            if (next.IsFailure)
            {
                yield return next.Error;
                yield break;
            }

            if (next.Value is null)
            {
                yield break;
            }

            yield return next.Value;
        }
    }

    public ValueTask<Result<int>> EnforceRetentionAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.WriteCount(_location, cancellationToken, db =>
        {
            var state = State(db);
            return Trim(db, nowUtc, state.TipSequence, state.LastDroppedSequence ?? 0, state.LastAnchoredSequence);
        });

    // SECURITY INVARIANT: INV-ROOT-ANCHORS & PRES-AUDIT-CHAIN (ADR-017 5A)
    // Pin unanchored rows beyond last_anchored_sequence up to a 2x hard safety cap so sequential Root anchor
    // catch-up survives outages while keeping disk growth strictly bounded.
    private int Trim(SqliteStoreConnection db, DateTimeOffset nowUtc, long tip, long lastDropped, long? lastAnchoredSequence)
    {
        var cutoff = SqliteStatement.RequireUtc(nowUtc) - _retention;
        var floor = nowUtc - _floor;
        var softKeepFrom = tip - _maxRows;
        var hardKeepFrom = tip - ((long)_maxRows * 2);
        var through = lastDropped;
        var withinFloor = 0;
        AuditDigest? digest = null;

        // A retained chain is a contiguous suffix, even when the clock moves backwards.
        // The gapless tip gives the cap boundary without counting the full trail on each append.
        using (var rows = db.Prepare("""
            SELECT sequence, occurred_at_utc, entry_digest FROM audit_entries ORDER BY sequence;
            """))
        {
            while (through < tip)
            {
                rows.RequireRow();
                var sequence = rows.Integer(0);
                if (sequence != through + 1)
                {
                    throw new InvalidDataException();
                }

                var occurred = rows.Utc(1);
                var shouldDropByPolicy = sequence <= softKeepFrom || occurred < cutoff;
                var pinnedForAnchor = lastAnchoredSequence is { } anchored
                    && sequence > anchored
                    && sequence > hardKeepFrom;
                if (!shouldDropByPolicy || pinnedForAnchor)
                {
                    break;
                }

                if (occurred > floor)
                {
                    withinFloor++;
                }

                through = sequence;
                digest = Digest(rows, 2);
            }
        }

        if (digest is null)
        {
            return 0;
        }

        using var update = db.Prepare("""
            UPDATE audit_state SET dropped_within_floor_count = dropped_within_floor_count + ?1,
                                   last_dropped_sequence = ?2, last_dropped_digest = ?3 WHERE id = 1;
            """);
        update.Bind(1, withinFloor);
        update.Bind(2, through);
        update.Bind(3, digest.Value);
        update.Execute();

        using var delete = db.Prepare("DELETE FROM audit_entries WHERE sequence <= ?1;");
        delete.Bind(1, through);
        delete.Execute();
        if (db.Changes != through - lastDropped)
        {
            throw new InvalidDataException();
        }

        return db.Changes;
    }

    private static AuditStoreState State(SqliteStoreConnection db)
    {
        using var row = db.Prepare("""
            SELECT tip_sequence, tip_digest, dropped_within_floor_count, last_dropped_sequence, last_dropped_digest,
                   last_anchored_sequence
            FROM audit_state WHERE id = 1;
            """);
        row.RequireRow();
        var state = new AuditStoreState(row.Integer(0), Digest(row, 1), row.Integer(2),
            row.IsNull(3) ? null : row.Integer(3), row.IsNull(4) ? null : Digest(row, 4),
            row.IsNull(5) ? null : row.Integer(5));
        if (state.TipSequence < 0 || (state.TipSequence == 0 && state.TipDigest != AuditDigest.Genesis) ||
            state.LastDroppedSequence.HasValue != (state.LastDroppedDigest is not null) ||
            state.LastDroppedSequence is < 1 || state.LastDroppedSequence > state.TipSequence ||
            state.DroppedWithinFloorCount < 0 || state.DroppedWithinFloorCount > (state.LastDroppedSequence ?? 0) ||
            state.LastAnchoredSequence is < 0 || state.LastAnchoredSequence > state.TipSequence)
        {
            throw new InvalidDataException();
        }

        return state;
    }

    private static AuditDigest Digest(SqliteStatement row, int column) =>
        SqliteStatement.Stored(AuditDigest.Create(row.Text(column)));

    private static ControlAuditEntry Rehydrate(SqliteStatement row) =>
        SqliteStatement.Stored(ControlAuditEntry.Rehydrate(
            SqliteStatement.Stored(ControlAuditEntryId.Create(row.Id(0))), row.Integer(1), row.Utc(2),
            row.Text(3), (ControlActionKind)checked((int)row.Integer(4)), row.Text(5), row.Boolean(6),
            row.OptionalText(7), Digest(row, 8), Digest(row, 9)));
}
