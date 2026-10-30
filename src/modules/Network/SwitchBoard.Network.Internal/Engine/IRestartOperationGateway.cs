using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// The future authenticated broker adapter owns provenance, custody and replay. Reserve never submits an
/// effect; SubmitOrRead never allocates unknown or retired keys. Cancellation ends waiting, not custody.
/// </summary>
public interface IRestartOperationGateway
{
    Task<RestartReservationReply> ReserveAsync(RestartIntent intent, CancellationToken cancellationToken);

    Task<RestartSubmissionReply> SubmitOrReadAsync(RestartRequestId requestId, RestartOperationId operationId,
        RestartIntent intent, CancellationToken cancellationToken);
}

/// <summary>Closed replies: a generic transport error cannot attest that no reservation was allocated.</summary>
// SECURITY INVARIANT: only these sealed variants can cross the port. Private base constructors and
// non-null received values prevent an open reply subtype or a default payload from implying evidence.
public abstract class RestartReservationReply
{
    private RestartReservationReply() { }

    public sealed class KnownNotAllocated(Error error) : RestartReservationReply
    {
        public Error Error { get; } = error ?? throw new ArgumentNullException(nameof(error));
    }

    public sealed class Received(RestartReservation reservation) : RestartReservationReply
    {
        public RestartReservation Reservation { get; } = reservation ?? throw new ArgumentNullException(nameof(reservation));
    }

    public sealed class Uncertain : RestartReservationReply { }
}

/// <summary>KnownNotSubmitted is a conclusive refusal/no-send, never inferred from a lost transport reply.</summary>
public abstract class RestartSubmissionReply
{
    private RestartSubmissionReply() { }

    public sealed class KnownNotSubmitted(Error error) : RestartSubmissionReply
    {
        public Error Error { get; } = error ?? throw new ArgumentNullException(nameof(error));
    }

    public sealed class Received(RestartOperationObservation observation) : RestartSubmissionReply
    {
        public RestartOperationObservation Observation { get; } = observation ?? throw new ArgumentNullException(nameof(observation));
    }

    public sealed class Uncertain(RestartOperationReason reason) : RestartSubmissionReply
    {
        public RestartOperationReason Reason { get; } = reason is RestartOperationReason.ObservationUnavailable
            or RestartOperationReason.ReplyMismatch or RestartOperationReason.WaitEnded
            ? reason : throw new ArgumentOutOfRangeException(nameof(reason));
    }
}
