using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Persistence.Configurations;

namespace SwitchBoard.Network.Persistence.Repositories;

/// <summary>What one reading of the row gives: each value, or nothing where what is there cannot be one.</summary>
internal sealed class StoredPolicy
{
    public long? Mode { get; set; }

    public long? ChangedAt { get; set; }
}

internal sealed class EfRecoveryPolicyRepository(NetworkDbContext dbContext) : IRecoveryPolicyRepository
{
    // SECURITY INVARIANT: the row is read as input. Whoever can write the file can put anything in a column,
    // and a number too large, a fraction, a text, or bytes must neither make the policy impossible to read, and
    // so impossible to set right, nor be rounded or converted into a mode it does not say. So the store is
    // asked for the mode only where it holds a whole number that fits, and for the instant only where it holds
    // one that is a date, and answers with nothing everywhere else. The table refuses such values as well;
    // this is for a row that was written around the table's own checks.
    private const string Read =
        "SELECT "
        + $"CASE WHEN typeof({RecoveryPolicyTable.Mode}) = 'integer' AND {RecoveryPolicyTable.Mode} BETWEEN {RecoveryPolicyTable.SmallestMode} AND {RecoveryPolicyTable.LargestMode} "
        + $"THEN {RecoveryPolicyTable.Mode} END AS \"{nameof(StoredPolicy.Mode)}\", "
        + $"CASE WHEN typeof({RecoveryPolicyTable.ChangedAt}) = 'integer' AND {RecoveryPolicyTable.ChangedAt} BETWEEN {RecoveryPolicyTable.EarliestInstant} AND {RecoveryPolicyTable.LatestInstant} "
        + $"THEN {RecoveryPolicyTable.ChangedAt} END AS \"{nameof(StoredPolicy.ChangedAt)}\" "
        + $"FROM {RecoveryPolicyTable.Name} WHERE {RecoveryPolicyTable.Id} = 1";

    // One statement, whether the row is there yet or not. Every value is a parameter; the names are this
    // project's own constants.
    private const string Write =
        $"INSERT INTO {RecoveryPolicyTable.Name} ({RecoveryPolicyTable.Id}, {RecoveryPolicyTable.Mode}, {RecoveryPolicyTable.ChangedAt}) "
        + "VALUES (@id, @mode, @changedAt) "
        + $"ON CONFLICT ({RecoveryPolicyTable.Id}) DO UPDATE SET "
        + $"{RecoveryPolicyTable.Mode} = excluded.{RecoveryPolicyTable.Mode}, {RecoveryPolicyTable.ChangedAt} = excluded.{RecoveryPolicyTable.ChangedAt}";

    public async Task<RecoveryPolicy> GetAsync(CancellationToken cancellationToken)
    {
        var rows = await dbContext.Database.SqlQueryRaw<StoredPolicy>(Read).ToListAsync(cancellationToken);
        return rows is [var row, ..]
            ? RecoveryPolicy.Stored(
                row.Mode is { } mode ? (int)mode : null,
                row.ChangedAt is { } changedAt ? DateTimeOffset.FromUnixTimeMilliseconds(changedAt) : null)
            : RecoveryPolicy.NeverSet();
    }

    public async Task<Result<TChange, Error>> ChangeAsync<TChange>(Func<RecoveryPolicy, Result<TChange, Error>> change, CancellationToken cancellationToken)
    {
        // The store's write lock is taken as the step begins, and held until it ends. Whatever else changes the
        // policy, in this program or in another, does it before this reads or after this has written. A
        // transaction that began by reading would let another's write in between, and this one would then
        // write over it what it decided from a policy that was no longer there.
        await using var step = await dbContext.Database.BeginTransactionAsync(cancellationToken);

        var policy = await GetAsync(cancellationToken);
        var read = (policy.Mode, policy.ChangedAt);
        var changed = change(policy);

        if (changed.IsSuccess && (policy.Mode, policy.ChangedAt) != read)
        {
            object[] values =
            [
                new SqliteParameter("@id", SqliteType.Integer) { Value = policy.Id.Value },
                new SqliteParameter("@mode", SqliteType.Integer) { Value = (int)policy.Mode },
                new SqliteParameter("@changedAt", SqliteType.Integer) { Value = policy.ChangedAt is { } at ? at.ToUnixTimeMilliseconds() : DBNull.Value },
            ];
            await dbContext.Database.ExecuteSqlRawAsync(Write, values, CancellationToken.None);
        }

        await step.CommitAsync(CancellationToken.None);
        return changed;
    }
}
