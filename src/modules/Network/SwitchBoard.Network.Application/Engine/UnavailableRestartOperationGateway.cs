using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;

namespace SwitchBoard.Network.Application.Engine;

/// <summary>No physical dependencies or fallback acceptance exist until the broker is qualified.</summary>
internal sealed class UnavailableRestartOperationGateway : IRestartOperationGateway
{
    public Task<RestartReservationReply> ReserveAsync(RestartIntent intent, CancellationToken cancellationToken) =>
        Task.FromResult<RestartReservationReply>(new RestartReservationReply.KnownNotAllocated(Unavailable()));

    public Task<RestartSubmissionReply> SubmitOrReadAsync(RestartRequestId requestId, RestartOperationId operationId,
        RestartIntent intent, CancellationToken cancellationToken) =>
        Task.FromResult<RestartSubmissionReply>(new RestartSubmissionReply.KnownNotSubmitted(Unavailable()));

    private static EngineUnavailableError Unavailable() => new("Privileged Restart operations are not connected; nothing was submitted.");
}
