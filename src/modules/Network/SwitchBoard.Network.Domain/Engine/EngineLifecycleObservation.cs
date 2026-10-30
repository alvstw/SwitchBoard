using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>A read-only projection of received evidence, never a lifecycle authority or journal.</summary>
public sealed record EngineLifecycleObservation
{
    private EngineLifecycleObservation(ProofAvailability proof, Maybe<EngineLifecycleReceipt> receipt)
    {
        Proof = proof;
        Receipt = receipt;
    }

    public ProofAvailability Proof { get; }

    public Maybe<EngineLifecycleReceipt> Receipt { get; }

    public static EngineLifecycleObservation Unknown { get; } = new(ProofAvailability.Unknown, Maybe<EngineLifecycleReceipt>.None);

    public static EngineLifecycleObservation Unavailable { get; } = new(ProofAvailability.Unavailable, Maybe<EngineLifecycleReceipt>.None);

    public static Result<EngineLifecycleObservation, Error> Current(EngineLifecycleReceipt? receipt)
    {
        // SECURITY INVARIANT: Current always carries corresponding received state and receipt metadata;
        // neither unavailable input nor a daemon default is evidence of Stopped, Sealed or Running.
        if (receipt is null)
        {
            return new InvalidValueError("A current lifecycle observation requires a received receipt.");
        }

        return new EngineLifecycleObservation(ProofAvailability.Current, receipt);
    }
}
