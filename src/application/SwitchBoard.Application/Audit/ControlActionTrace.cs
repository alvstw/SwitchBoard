using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Application.Contracts.Messaging;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Audit;

/// <summary>
/// Follows one control command through its handler so the audit trail can describe what really happened. The
/// audit middleware creates it before the handler runs and reads it afterwards; the handler adds what it
/// learns in between.
/// </summary>
public sealed class ControlActionTrace
{
    /// <summary>Recorded when a handler ended without reporting an outcome, which only an unexpected failure causes.</summary>
    public const string UnexpectedFailureReason = "The action ended unexpectedly.";

    public ControlActionTrace(IControlCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);

        Actor = command.Actor;
        Action = new ControlAction(command.ActionKind, command.AuditTarget, command.AuditRequestedValue);
    }

    public ActorDto Actor { get; }

    public ControlAction Action { get; private set; }

    /// <summary>How the action ended; absent until the handler reports it.</summary>
    public ControlOutcome? Outcome { get; private set; }

    public string? Reason { get; private set; }

    /// <summary>Records the value that was in effect before the action changed it.</summary>
    public void ObservePreviousValue(string? previousValue) => Action = Action.WithPreviousValue(previousValue);

    /// <summary>
    /// Reports how the action ended and hands the result back unchanged, so a handler finishes with
    /// <c>return trace.Complete(result)</c>.
    /// </summary>
    public Result<TResponse, Error> Complete<TResponse>(Result<TResponse, Error> result)
    {
        if (result.TryGetError(out var error))
        {
            Outcome = Classify(error);

            // SECURITY INVARIANT: only messages SwitchBoard authored reach the audit trail. Errors are the
            // model's own types, so no stack detail, path, or raw engine output can land in a store operators
            // read back.
            Reason = error.Message;
        }
        else
        {
            Outcome = ControlOutcome.Succeeded;
            Reason = null;
        }

        return result;
    }

    internal RecordControlAction ToRecordCommand() => new(
        Actor,
        Action.Kind,
        Action.Target,
        Action.PreviousValue,
        Action.RequestedValue,
        Outcome ?? ControlOutcome.Failed,
        Outcome is null ? UnexpectedFailureReason : Reason);

    /// <summary>A refusal by the model is rejected; anything that stopped a valid request is failed.</summary>
    private static ControlOutcome Classify(Error error) => error switch
    {
        InvalidValueError or NotFoundError or BusinessRuleError => ControlOutcome.Rejected,
        _ => ControlOutcome.Failed,
    };
}
