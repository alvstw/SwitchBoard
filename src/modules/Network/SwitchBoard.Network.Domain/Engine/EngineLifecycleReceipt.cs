using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// Structurally valid received lifecycle metadata. Construction does not authenticate a broker or establish
/// physical safety or freshness. The source must establish those before presenting the receipt as current.
/// </summary>
public sealed record EngineLifecycleReceipt
{
    private EngineLifecycleReceipt(VerifiedNetworkState state, long generation, long fencingEpoch, DateTimeOffset observedAt)
    {
        State = state;
        Generation = generation;
        FencingEpoch = fencingEpoch;
        ObservedAt = observedAt;
    }

    public VerifiedNetworkState State { get; }

    public long Generation { get; }

    public long FencingEpoch { get; }

    public DateTimeOffset ObservedAt { get; }

    public static Result<EngineLifecycleReceipt, Error> Create(
        VerifiedNetworkState state,
        long generation,
        long fencingEpoch,
        DateTimeOffset observedAt)
    {
        // SECURITY INVARIANT: unknown state or missing ordering/observation metadata cannot become a
        // current lifecycle receipt. These checks validate shape, not native effects or broker provenance.
        if (!Enum.IsDefined(state) || generation <= 0 || fencingEpoch <= 0
            || observedAt == default || observedAt.Offset != TimeSpan.Zero)
        {
            return new InvalidValueError("A lifecycle receipt requires a known state, positive generation and fencing epoch, and a UTC observation time.");
        }

        return new EngineLifecycleReceipt(state, generation, fencingEpoch, observedAt);
    }
}
