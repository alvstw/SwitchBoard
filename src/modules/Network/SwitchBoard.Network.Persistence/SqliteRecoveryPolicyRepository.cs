using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Network.Persistence;

public sealed class SqliteRecoveryPolicyRepository(IStorageLocation location) : IRecoveryPolicyRepository
{
    public ValueTask<Result<RecoveryPolicy?>> LoadAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db => Load(db)?.Policy);

    public ValueTask<Result<PersistedRecoveryState?>> LoadStateAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, Load);

    private static PersistedRecoveryState? Load(SqliteStoreConnection db)
    {
        using var row = db.Prepare("""
            SELECT policy_id, recovery_mode, circuit_tripped, action_timestamps_utc_json, updated_at_utc
            FROM network_recovery_state WHERE id = 1
            """);
        if (!row.Read())
        {
            return null;
        }
        var policy = RecoveryPolicy.Rehydrate(StoredValue.Require(RecoveryPolicyId.Create(row.Id(0))),
            (RecoveryMode)row.Int(1), row.Bool(2), row.Utc(4));
        var timestamps = JsonSerializer.Deserialize(row.Text(3), CanonicalConfigJsonContext.Default.StringArray)
            ?? throw new InvalidDataException();
        return new(policy, timestamps.Select(StoredValue.ParseUtc).ToArray());
    }

    public ValueTask<UnitResult> SaveAsync(RecoveryPolicy policy, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            // A policy-only update must not reset the persisted action budget.
            Save(db, policy, Load(db)?.ActionTimestampsUtc ?? []);
        });

    public ValueTask<UnitResult> SaveStateAsync(RecoveryPolicy policy, IReadOnlyList<DateTimeOffset> actionTimestampsUtc,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db => Save(db, policy, actionTimestampsUtc));

    private static void Save(SqliteStoreConnection db, RecoveryPolicy policy, IReadOnlyList<DateTimeOffset> actions)
    {
        // Each quoted timestamp plus separator costs 31 bytes.
        if (actions.Count > 4096 / 31)
        {
            throw new InvalidDataException();
        }
        var timestamps = JsonSerializer.Serialize(actions.Select(StoredValue.Utc).ToArray(), CanonicalConfigJsonContext.Default.StringArray);
        db.Execute("""
            INSERT INTO network_recovery_state
                (id, policy_id, recovery_mode, circuit_tripped, action_timestamps_utc_json, updated_at_utc)
            VALUES (1, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET policy_id = excluded.policy_id, recovery_mode = excluded.recovery_mode,
                circuit_tripped = excluded.circuit_tripped, action_timestamps_utc_json = excluded.action_timestamps_utc_json,
                updated_at_utc = excluded.updated_at_utc
            """, policy.Id.Value, (int)policy.Mode, policy.CircuitTripped, timestamps, policy.UpdatedAtUtc);
    }
}
