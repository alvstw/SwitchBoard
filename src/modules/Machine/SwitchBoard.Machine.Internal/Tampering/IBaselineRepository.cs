using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Internal.Tampering;

/// <summary>Where the baseline is kept. There is one, so nothing here takes an identity.</summary>
public interface IBaselineRepository
{
    /// <summary>
    /// The stored baseline, or the baseline where nothing was ever approved, read whole or not at all. Whatever
    /// the rows hold, this answers: what is there and is not understood is not approved. It fails when the store
    /// holds more than a baseline can, with <see cref="BaselineNotWholeError"/>, and never takes part of what is
    /// there for the whole of it. It fails too, with an unavailable error, where a lock it needs is not had within
    /// the store's allowance, its file cannot be opened, or it does not hold the baseline's tables. A reading beside
    /// another program's write needs no such lock: it reads the store as it was before that write.
    /// </summary>
    Task<Result<MachineBaseline, Error>> GetAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Reads the baseline, hands it to <paramref name="approve"/>, and writes every set the approval approved,
    /// whole, in place of what was stored of it, as one step that nothing else can come between. Nothing is
    /// written when the approval is refused, or when the store fails as <see cref="GetAsync"/> says it can.
    /// </summary>
    /// <remarks>
    /// The caller can go away until the approval has been decided. After that the step is finished whatever the
    /// caller does, so that what is stored and what is recorded as done agree.
    /// </remarks>
    Task<Result<TResult, Error>> ApproveAsync<TResult>(
        Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
        CancellationToken cancellationToken);
}
