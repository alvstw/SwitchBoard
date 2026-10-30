using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

public static class GetEngineLifecycleHandler
{
    public static Task<Result<EngineLifecycleDto, Error>> Handle(
        GetEngineLifecycle query,
        IEngineLifecycleSource source,
        CancellationToken cancellation) =>
        source.ReadAsync(cancellation).Map(observation => new EngineLifecycleDto(
            observation.Proof,
            observation.Receipt.HasValue
                ? new EngineLifecycleReceiptDto(
                    observation.Receipt.Value.State,
                    observation.Receipt.Value.Generation,
                    observation.Receipt.Value.FencingEpoch,
                    observation.Receipt.Value.ObservedAt)
                : null,
            observation.Proof == ProofAvailability.Unavailable ? "Privileged engine lifecycle is not connected." : null));
}
