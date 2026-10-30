using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// Reads observations only. A connected adapter must verify broker provenance and currentness before
/// returning Current. A constructed domain receipt alone establishes neither. This port grants no effects.
/// </summary>
public interface IEngineLifecycleSource
{
    Task<Result<EngineLifecycleObservation, Error>> ReadAsync(CancellationToken cancellationToken);
}
