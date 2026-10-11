using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>Where the recovery policy is kept. There is one, so nothing here takes an identity.</summary>
public interface IRecoveryPolicyRepository
{
    /// <summary>
    /// The stored policy, or the policy where nobody has set anything. Whatever the row holds, this answers:
    /// what is there and is no mode comes back as a policy that is acted on as off. It fails only when the
    /// store itself cannot be read.
    /// </summary>
    Task<RecoveryPolicy> GetAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Reads the policy, hands it to <paramref name="change"/>, and writes what that made of it, as one step
    /// that nothing else can come between. The daemon and the command both change the policy, and can do it at
    /// the same moment: each then reads what the other wrote, or writes before the other reads. Nothing is
    /// written when the change is refused, or when it changed nothing.
    /// </summary>
    /// <remarks>
    /// The caller can go away until the change has been decided. After that the step is finished whatever the
    /// caller does, so that what is stored and what is recorded as done agree.
    /// </remarks>
    Task<Result<TChange, Error>> ChangeAsync<TChange>(Func<RecoveryPolicy, Result<TChange, Error>> change, CancellationToken cancellationToken);
}
