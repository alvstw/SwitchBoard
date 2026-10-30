using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>No privileged lifecycle source is connected. Reads neither the engine nor this Mac.</summary>
internal sealed class UnavailableEngineLifecycleSource : IEngineLifecycleSource
{
    // SECURITY INVARIANT: absent privileged evidence is Unavailable, never a fabricated physical state.
    public Task<Result<EngineLifecycleObservation, Error>> ReadAsync(CancellationToken cancellationToken) =>
        Task.FromResult(Result.Success<EngineLifecycleObservation, Error>(EngineLifecycleObservation.Unavailable));
}
