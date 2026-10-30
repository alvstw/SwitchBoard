using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;
using Wolverine;

namespace SwitchBoard.Platform.Application.Audit;

/// <summary>
/// Wolverine middleware woven around every <see cref="IControlCommand"/> handler. It is what makes "every
/// control attempt is audited" a property of the bus rather than something each handler has to remember.
/// </summary>
public static class ControlAuditMiddleware
{
    /// <summary>Runs before the handler. The trace it returns is passed to the handler and to <see cref="FinallyAsync"/>.</summary>
    public static ControlActionTrace Before(IControlCommand command) => new(command);

    // SECURITY INVARIANT: the entry is written in a finally block and without the caller's cancellation token.
    // Whether the handler succeeded, refused, failed, or threw, and whether or not the client is still
    // connected, the attempt is recorded. The Audit context owns the store, so the record is sent to it as a
    // message and handled inline: when a control command returns, its audit entry exists.
    public static Task FinallyAsync(ControlActionTrace trace, IMessageBus bus) =>
        bus.InvokeAsync(ToRecordCommand(trace), CancellationToken.None);

    /// <summary>What the trail is told about a command. An operation with no disposition stays uncertain; an immediate command defaults to failed.</summary>
    internal static RecordControlAction ToRecordCommand(ControlActionTrace trace) => new(
        trace.Actor,
        trace.Kind,
        trace.Target,
        trace.PreviousValue,
        trace.RequestedValue,
        trace.Outcome ?? ControlOutcome.Failed,
        trace.Outcome is null ? ControlActionTrace.UnexpectedFailureReason : trace.Reason,
        trace.RequestId,
        trace.OperationId);
}
