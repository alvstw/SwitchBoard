using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>The engine as the domain sees it: a process that can be asked about its own state.</summary>
public interface IEngineGateway
{
    Task<Result<EngineStatus, Error>> GetStatusAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Reads the engine as it is running now, once and whole, for the leak audit: its settings in force, its
    /// rules, and its proxies. It asks, and changes nothing. An engine that does not answer is an
    /// <see cref="EngineUnavailableError"/>, and so is one that answers with what is no answer at all; an
    /// answer that came and cannot be read in some part is a reading in which that part is not told. It never
    /// throws for what the engine answered.
    /// </summary>
    Task<Result<RunningEngine, Error>> ReadRunningAsync(CancellationToken cancellationToken);
}
