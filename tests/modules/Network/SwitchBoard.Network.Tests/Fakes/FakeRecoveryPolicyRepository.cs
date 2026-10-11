using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.Tests.Fakes;

/// <summary>The store of the recovery policy, kept in memory, which says what was asked of it.</summary>
internal sealed class FakeRecoveryPolicyRepository : IRecoveryPolicyRepository
{
    private (int? Mode, DateTimeOffset? ChangedAt)? _row;
    private int _reads;

    /// <summary>What the store holds now, read as the model reads it.</summary>
    public RecoveryPolicy Stored => _row is { } row ? RecoveryPolicy.Stored(row.Mode, row.ChangedAt) : RecoveryPolicy.NeverSet();

    public int Reads => Volatile.Read(ref _reads);

    /// <summary>How often the row was written. A change that is refused, or that changes nothing, writes nothing.</summary>
    public int Writes { get; private set; }

    /// <summary>What a write fails with, when the store is to fail.</summary>
    public Exception? WriteFailure { get; set; }

    public Task<RecoveryPolicy> GetAsync(CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _reads);
        return Task.FromResult(Stored);
    }

    public Task<Result<TChange, Error>> ChangeAsync<TChange>(Func<RecoveryPolicy, Result<TChange, Error>> change, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var policy = Stored;
        var read = (policy.Mode, policy.ChangedAt);
        var changed = change(policy);
        if (changed.IsSuccess && (policy.Mode, policy.ChangedAt) != read)
        {
            if (WriteFailure is { } failure)
            {
                throw failure;
            }

            _row = ((int)policy.Mode, policy.ChangedAt);
            Writes++;
        }

        return Task.FromResult(changed);
    }

    /// <summary>
    /// Puts a row in the store as someone writing the file would: whatever number, a mode or not, or nothing
    /// that is a number at all.
    /// </summary>
    public FakeRecoveryPolicyRepository Holding(int? mode, DateTimeOffset? changedAt = null)
    {
        _row = (mode, changedAt);
        return this;
    }
}
