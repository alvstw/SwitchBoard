using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// The gateway through which a browser reaches the engine's web UI. SwitchBoard owns it: the engine has no
/// listener of its own for this, so opening and closing the gateway is what opens and closes the engine UI.
/// </summary>
public interface IEngineUiGateway
{
    EngineUiStatus GetStatus();

    /// <summary>Starts listening under the given grant, replacing any earlier one.</summary>
    Task<Result<EngineUiStatus, Error>> OpenAsync(EngineUiAccess access, CancellationToken cancellationToken);

    /// <summary>Stops listening. Closing a closed gateway changes nothing.</summary>
    Task<EngineUiStatus> CloseAsync(CancellationToken cancellationToken);
}
