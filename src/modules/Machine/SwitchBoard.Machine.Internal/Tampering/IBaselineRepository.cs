using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Internal.Tampering;

/// <summary>Where the baseline is kept. There is one, so nothing here takes an identity.</summary>
public interface IBaselineRepository
{
    /// <summary>
    /// The stored baseline, or the baseline where nothing was ever approved. Whatever the rows hold, this
    /// answers: what is there and is not understood is not approved. It fails only when the store itself cannot
    /// be read.
    /// </summary>
    Task<MachineBaseline> GetAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Reads the baseline, hands it to <paramref name="approve"/>, and writes every set the approval approved,
    /// whole, in place of what was stored of it, as one step that nothing else can come between. Nothing is
    /// written when the approval is refused.
    /// </summary>
    /// <remarks>
    /// The caller can go away until the approval has been decided. After that the step is finished whatever the
    /// caller does, so that what is stored and what is recorded as done agree.
    /// </remarks>
    Task<Result<TResult, Error>> ApproveAsync<TResult>(
        Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
        CancellationToken cancellationToken);
}
