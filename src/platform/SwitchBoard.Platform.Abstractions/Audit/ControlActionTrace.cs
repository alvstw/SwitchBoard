using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Platform.Abstractions.Audit;

/// <summary>
/// Follows one control command through its handler so the audit trail can describe what really happened. The
/// audit middleware creates it before the handler runs and reads it afterwards; the handler, in whichever
/// module it lives, adds what it learns in between.
/// </summary>
public sealed class ControlActionTrace
{
    /// <summary>Recorded when a handler ended without reporting an outcome, which only an unexpected failure causes.</summary>
    public const string UnexpectedFailureReason = "The action ended unexpectedly.";

    public ControlActionTrace(IControlCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);

        Actor = command.Actor;
        Kind = command.ActionKind;
        Target = command.AuditTarget;
        RequestedValue = command.AuditRequestedValue;
    }

    public ActorDto Actor { get; }

    public ControlActionKind Kind { get; }

    // Text here is as the caller supplied it. The audit trail bounds and cleans it when the entry is recorded.
    public string Target { get; }

    public string? RequestedValue { get; }

    /// <summary>The value in effect before the action, once the handler has observed it.</summary>
    public string? PreviousValue { get; private set; }

    /// <summary>How the action ended; absent until the handler reports it.</summary>
    public ControlOutcome? Outcome { get; private set; }

    public string? Reason { get; private set; }

    /// <summary>Records the value that was in effect before the action changed it.</summary>
    public void ObservePreviousValue(string? previousValue) => PreviousValue = previousValue;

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

    /// <summary>A refusal by the model is rejected; anything that stopped a valid request is failed.</summary>
    private static ControlOutcome Classify(Error error) => error switch
    {
        InvalidValueError or NotFoundError or BusinessRuleError => ControlOutcome.Rejected,
        _ => ControlOutcome.Failed,
    };
}
