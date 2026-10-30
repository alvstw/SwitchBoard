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

    public const string OperationAcceptedReason = "The operation was accepted; completion has not been observed.";
    public const string OperationUncertainReason = "The operation's disposition could not be confirmed.";

    private readonly bool _isOperation;
    private bool _operationObserved;

    public ControlActionTrace(IControlCommand command)
    {
        ArgumentNullException.ThrowIfNull(command);

        Actor = command.Actor;
        Kind = command.ActionKind;
        Target = command.AuditTarget;
        RequestedValue = command.AuditRequestedValue;
        _isOperation = command is IOperationControlCommand;
        if (_isOperation)
        {
            // SECURITY INVARIANT: an operation that throws or reports no disposition is uncertain, never
            // failed or succeeded on the strength of a handler return or a lost caller connection.
            Outcome = ControlOutcome.Uncertain;
            Reason = OperationUncertainReason;
        }
    }

    public ActorDto Actor { get; }

    public ControlActionKind Kind { get; }

    // Text here is as the caller supplied it. The audit trail bounds and cleans it when the entry is recorded.
    public string Target { get; }

    public string? RequestedValue { get; }

    /// <summary>The value in effect before the action, once the handler has observed it.</summary>
    public string? PreviousValue { get; private set; }

    /// <summary>The reported outcome; an operation starts uncertain until its handler reports evidence.</summary>
    public ControlOutcome? Outcome { get; private set; }

    public string? Reason { get; private set; }

    public Guid? RequestId { get; private set; }

    public Guid? OperationId { get; private set; }

    /// <summary>Binds identifiers already validated by the owning module; this establishes no broker provenance.</summary>
    public void ObserveOperation(Guid requestId, Guid operationId)
    {
        RequireOperation();
        // SECURITY INVARIANT: malformed or changed correlation cannot relabel an operation observation.
        // Identifiers are bound only after the owning module has validated correspondence to its intent.
        if (!IsOperationId(requestId) || !IsOperationId(operationId))
        {
            throw new ArgumentException("Operation correlation requires two nonempty UUIDv7 identifiers.");
        }

        if (RequestId is not null && (RequestId != requestId || OperationId != operationId))
        {
            throw new InvalidOperationException("Operation correlation cannot change during a control attempt.");
        }

        RequestId = requestId;
        OperationId = operationId;
    }

    public void ObserveOperationAccepted() => ObserveOperationOutcome(ControlOutcome.Accepted, OperationAcceptedReason, requiresCorrelation: true);

    public void ObserveOperationSucceeded() => ObserveOperationOutcome(ControlOutcome.Succeeded, null, requiresCorrelation: true);

    public void ObserveOperationUncertain() => ObserveOperationOutcome(ControlOutcome.Uncertain, OperationUncertainReason, requiresCorrelation: false);

    /// <summary>Records conclusive authority settlement, using only a reason authored by SwitchBoard.</summary>
    public void ObserveOperationFailed(string authoredReason)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(authoredReason);
        ObserveOperationOutcome(ControlOutcome.Failed, authoredReason, requiresCorrelation: true);
    }

    private void ObserveOperationOutcome(ControlOutcome outcome, string? reason, bool requiresCorrelation)
    {
        RequireOperation();
        if (requiresCorrelation && RequestId is null)
        {
            throw new InvalidOperationException("The operation's identifiers must be observed before its disposition.");
        }

        Outcome = outcome;
        Reason = reason;
        _operationObserved = true;
    }

    private void RequireOperation()
    {
        if (!_isOperation)
        {
            throw new InvalidOperationException("This command does not describe an operation.");
        }
    }

    private static bool IsOperationId(Guid value)
    {
        Span<byte> bytes = stackalloc byte[16];
        return value != Guid.Empty && value.Version == 7
            && value.TryWriteBytes(bytes, bigEndian: true, out _)
            && (bytes[8] & 0xc0) == 0x80;
    }

    /// <summary>Records the value that was in effect before the action changed it.</summary>
    public void ObservePreviousValue(string? previousValue) => PreviousValue = previousValue;

    /// <summary>
    /// Reports how the action ended and hands the result back unchanged, so a handler finishes with
    /// <c>return trace.Complete(result)</c>.
    /// </summary>
    public Result<TResponse, Error> Complete<TResponse>(Result<TResponse, Error> result)
    {
        // SECURITY INVARIANT: explicit operation evidence outranks a generic Result, including an
        // uncertain reservation whose identifiers were lost. A successful payload is not completion proof.
        if (_operationObserved)
        {
            return result;
        }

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
            if (_isOperation)
            {
                Outcome = ControlOutcome.Uncertain;
                Reason = OperationUncertainReason;
                throw new InvalidOperationException("An operation result succeeded without an explicit disposition observation.");
            }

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
