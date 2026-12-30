using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Platform.Persistence;

public sealed class SqliteFsmTransitionStore : IFsmTransitionStore
{
    private const int DefaultMaxRows = 10_000;
    private readonly IStorageLocation _location;
    private readonly TimeProvider _clock;
    private readonly int _maxRows;
    private readonly TimeSpan _retention;

    public SqliteFsmTransitionStore(IStorageLocation location, TimeProvider clock)
        : this(location, clock, DefaultMaxRows)
    {
    }

    internal SqliteFsmTransitionStore(IStorageLocation location, TimeProvider clock, int maxRows = DefaultMaxRows, TimeSpan? retention = null)
    {
        _location = location;
        _clock = clock;
        _maxRows = maxRows;
        _retention = retention ?? TimeSpan.FromDays(14);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(_maxRows);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(_retention, TimeSpan.Zero);
    }

    public ValueTask<UnitResult> RecordAsync(FsmTransitionRecord record, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(_location, cancellationToken, db =>
        {
            var now = SqliteStatement.RequireUtc(_clock.GetUtcNow());
            using var insert = db.Prepare("""
                INSERT INTO fsm_transitions (id, machine_name, from_state, event_name, to_state, at_utc,
                                             accepted, operation_id, engine_generation, detail)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);
                """);
            insert.Bind(1, EntityId.NewGuidV7(now).ToString("D"));
            insert.Bind(2, record.MachineName);
            insert.Bind(3, record.FromState);
            insert.Bind(4, record.EventName);
            insert.Bind(5, record.ToState);
            insert.BindUtc(6, record.AtUtc);
            insert.Bind(7, record.Accepted ? 1 : 0);
            insert.Bind(8, record.OperationId);
            insert.Bind(9, record.EngineGeneration);
            insert.Bind(10, record.Detail);
            insert.Execute();
            Trim(db, now);
        });

    public ValueTask<Result<IReadOnlyList<FsmTransitionRecord>>> QueryRecentAsync(
        string? machineName = null, int limit = 100, bool changesOnly = false, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyList<FsmTransitionRecord>>(_location, cancellationToken, db =>
        {
            if (limit is < 1 or > 500)
            {
                throw new StoreException(new InvalidValueError("The transition limit must be 1 to 500."));
            }

            const string select = """
                SELECT machine_name, from_state, event_name, to_state, at_utc, accepted, operation_id, engine_generation, detail
                FROM fsm_transitions
                """;
            var filters = new List<string>(2);
            if (machineName is not null)
            {
                filters.Add("machine_name = ?2");
            }

            if (changesOnly)
            {
                filters.Add("(from_state != to_state OR accepted = 0)");
            }

            var where = filters.Count == 0 ? string.Empty : " WHERE " + string.Join(" AND ", filters);
            using var rows = db.Prepare(select + where + " ORDER BY at_utc DESC, id DESC LIMIT ?1;");
            rows.Bind(1, limit);
            if (machineName is not null)
            {
                rows.Bind(2, machineName);
            }

            var records = new List<FsmTransitionRecord>();
            while (rows.Read())
            {
                records.Add(new FsmTransitionRecord(rows.Text(0), rows.Text(1), rows.Text(2), rows.Text(3),
                    rows.Utc(4), rows.Boolean(5), rows.Integer(6), rows.Integer(7), rows.OptionalText(8)));
            }

            return records;
        });

    public ValueTask<Result<int>> TrimAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.WriteCount(_location, cancellationToken, db => Trim(db, nowUtc));

    private int Trim(SqliteStoreConnection db, DateTimeOffset nowUtc)
    {
        using var expired = db.Prepare("DELETE FROM fsm_transitions WHERE at_utc < ?1;");
        expired.BindUtc(1, SqliteStatement.RequireUtc(nowUtc) - _retention);
        expired.Execute();
        var removed = db.Changes;

        using var excess = db.Prepare("""
            DELETE FROM fsm_transitions WHERE id IN (
                SELECT id FROM fsm_transitions ORDER BY at_utc, id
                LIMIT max(0, (SELECT count(*) FROM fsm_transitions) - ?1)
            );
            """);
        excess.Bind(1, _maxRows);
        excess.Execute();
        return checked(removed + db.Changes);
    }
}
