using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Engine;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions.Audit;

namespace SwitchBoard.Network.Application.Engine;

public static class RestartEngineHandler
{
    public static async Task<Result<RestartOperationDto, Error>> Handle(RestartEngine command, ControlActionTrace trace,
        IRestartOperationGateway gateway, TimeProvider timeProvider, CancellationToken cancellation)
    {
        var validated = RestartInput.Validate(command.Intent, command.Actor)
            .Bind(intent => RestartRequestId.Create(command.RequestId)
                .Bind(request => RestartOperationId.Create(command.OperationId).Map(operation => (Intent: intent, Request: request, Operation: operation))));
        if (validated.IsFailure)
        {
            return trace.Complete(Result.Failure<RestartOperationDto, Error>(validated.Error));
        }

        var input = validated.Value;
        trace.ObserveOperation(input.Request.Value, input.Operation.Value);
        if (cancellation.IsCancellationRequested)
        {
            return trace.Complete(Result.Failure<RestartOperationDto, Error>(
                new EngineUnavailableError("Restart was not submitted because waiting ended before dispatch.")));
        }

        RestartSubmissionReply reply;
        try
        {
            // SECURITY INVARIANT: cancellation bounds this wait only. The gateway may have crossed the
            // submission boundary; a timeout or cancellation can never claim conclusive failure/no effect.
            reply = await gateway.SubmitOrReadAsync(input.Request, input.Operation, input.Intent, cancellation);
        }
        catch (TimeoutException)
        {
            return Uncertain(command, trace, timeProvider, RestartOperationReason.WaitEnded);
        }
        catch (OperationCanceledException)
        {
            return Uncertain(command, trace, timeProvider, RestartOperationReason.WaitEnded);
        }

        switch (reply)
        {
            case RestartSubmissionReply.KnownNotSubmitted refused:
                return trace.Complete(Result.Failure<RestartOperationDto, Error>(refused.Error));
            case RestartSubmissionReply.Uncertain unknown:
                return Uncertain(command, trace, timeProvider, unknown.Reason);
            case RestartSubmissionReply.Received received:
                var observation = received.Observation;
                // SECURITY INVARIANT: a reply for another operation/intent cannot become positive evidence
                // for this one. After possible submission retain the original IDs and report Uncertain.
                if (observation.RequestId != input.Request || observation.OperationId != input.Operation || observation.Intent != input.Intent)
                {
                    return Uncertain(command, trace, timeProvider, RestartOperationReason.ReplyMismatch);
                }

                switch (observation.State)
                {
                    case RestartOperationState.Accepted:
                        trace.ObserveOperationAccepted();
                        break;
                    case RestartOperationState.Completed:
                        trace.ObserveOperationSucceeded();
                        break;
                    case RestartOperationState.Uncertain:
                        trace.ObserveOperationUncertain();
                        break;
                    case RestartOperationState.Failed:
                        trace.ObserveOperationFailed(RestartOperationObservation.Describe(observation.Reason!.Value));
                        break;
                    default:
                        throw new InvalidOperationException("The Restart observation has no understood state.");
                }

                return trace.Complete(Result.Success<RestartOperationDto, Error>(observation.ToDto()));
            default:
                throw new InvalidOperationException("The Restart gateway returned no understood disposition.");
        }
    }

    private static Result<RestartOperationDto, Error> Uncertain(RestartEngine command, ControlActionTrace trace,
        TimeProvider timeProvider, RestartOperationReason reason)
    {
        trace.ObserveOperationUncertain();
        return trace.Complete(Result.Success<RestartOperationDto, Error>(new RestartOperationDto(
            command.RequestId, command.OperationId, command.Intent, RestartOperationState.Uncertain,
            timeProvider.GetUtcNow(), RestartOperationObservation.Describe(reason))));
    }
}
