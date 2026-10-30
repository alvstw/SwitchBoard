using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions.Audit;

namespace SwitchBoard.Network.Application.Engine;

public static class ReserveEngineRestartHandler
{
    public static async Task<Result<RestartReservationDto, Error>> Handle(ReserveEngineRestart command,
        ControlActionTrace trace, IRestartOperationGateway gateway, CancellationToken cancellation)
    {
        var intent = RestartInput.Validate(command.Intent, command.Actor);
        if (intent.IsFailure)
        {
            return trace.Complete(Result.Failure<RestartReservationDto, Error>(intent.Error));
        }

        if (cancellation.IsCancellationRequested)
        {
            return trace.Complete(Result.Failure<RestartReservationDto, Error>(
                new EngineUnavailableError("Restart reservation was not sent because waiting ended before dispatch.")));
        }

        RestartReservationReply reply;
        try
        {
            reply = await gateway.ReserveAsync(intent.Value, cancellation);
        }
        catch (TimeoutException)
        {
            return Uncertain(trace);
        }
        catch (OperationCanceledException)
        {
            return Uncertain(trace);
        }

        switch (reply)
        {
            case RestartReservationReply.KnownNotAllocated refused:
                return trace.Complete(Result.Failure<RestartReservationDto, Error>(refused.Error));
            case RestartReservationReply.Received received:
                // SECURITY INVARIANT: a reservation's exact intent is checked before recording returned
                // correlation or success. Lost/mismatched replies fabricate no partial identifiers.
                if (received.Reservation.Intent != intent.Value)
                {
                    return Uncertain(trace);
                }

                trace.ObserveOperation(received.Reservation.RequestId.Value, received.Reservation.OperationId.Value);
                trace.ObserveOperationSucceeded();
                return trace.Complete(Result.Success<RestartReservationDto, Error>(received.Reservation.ToDto()));
            case RestartReservationReply.Uncertain:
                return Uncertain(trace);
            default:
                throw new InvalidOperationException("The Restart reservation gateway returned no understood disposition.");
        }
    }

    private static Result<RestartReservationDto, Error> Uncertain(ControlActionTrace trace)
    {
        trace.ObserveOperationUncertain();
        return trace.Complete(Result.Failure<RestartReservationDto, Error>(new EngineUnavailableError(
            "The Restart reservation could not be confirmed; no Restart was submitted and no identifiers are available.")));
    }
}
