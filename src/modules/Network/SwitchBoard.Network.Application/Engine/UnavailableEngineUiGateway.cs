using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>
/// The gateway in a host that cannot listen for browsers, such as the CLI. It is always closed and says why it
/// cannot open. The daemon replaces it with the real one.
/// </summary>
internal sealed class UnavailableEngineUiGateway : IEngineUiGateway
{
    public EngineUiStatus GetStatus() => EngineUiStatus.Closed;

    public Task<Result<EngineUiStatus, Error>> OpenAsync(EngineUiAccess access, CancellationToken cancellationToken) =>
        Task.FromResult(Result.Failure<EngineUiStatus, Error>(
            new EngineUiUnavailableError("The engine UI can only be opened through the running daemon.")));

    public Task<EngineUiStatus> CloseAsync(CancellationToken cancellationToken) => Task.FromResult(EngineUiStatus.Closed);
}
