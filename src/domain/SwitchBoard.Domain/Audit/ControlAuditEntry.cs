using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Shared.Audit;
using SwitchBoard.Shared.Domain;

namespace SwitchBoard.Domain.Audit;

/// <summary>
/// An immutable record that an actor attempted a control action and how it ended. Entries are only ever
/// appended; nothing in the model changes or removes one.
/// </summary>
public sealed class ControlAuditEntry : AggregateRoot<ControlAuditEntryId>
{
    /// <summary>Recorded when an action that did not succeed arrives without an explanation.</summary>
    public const string UnexplainedReason = "No reason was recorded.";

    private ControlAuditEntry()
    {
    }

    private ControlAuditEntry(
        ControlAuditEntryId id,
        DateTimeOffset occurredAt,
        Actor actor,
        ControlAction action,
        ControlOutcome outcome,
        string? reason)
        : base(id)
    {
        OccurredAt = occurredAt;
        ActorKind = actor.Kind;
        ActorTokenId = actor.TokenId;
        ActorName = actor.Name;
        Action = action.Kind;
        Target = action.Target;
        PreviousValue = action.PreviousValue;
        RequestedValue = action.RequestedValue;
        Outcome = outcome;
        Reason = reason;
    }

    public DateTimeOffset OccurredAt { get; private set; }

    public ActorKind ActorKind { get; private set; }

    public AccessTokenId? ActorTokenId { get; private set; }

    public string ActorName { get; private set; } = string.Empty;

    public ControlActionKind Action { get; private set; }

    public string Target { get; private set; } = string.Empty;

    public string? PreviousValue { get; private set; }

    public string? RequestedValue { get; private set; }

    public ControlOutcome Outcome { get; private set; }

    public string? Reason { get; private set; }

    /// <summary>
    /// Records an attempt. Recording never refuses: an audit trail that could reject an entry would have a gap
    /// exactly where something went wrong. A successful action carries no reason; any other always carries one.
    /// </summary>
    public static ControlAuditEntry Record(
        ControlAuditEntryId id,
        DateTimeOffset occurredAt,
        Actor actor,
        ControlAction action,
        ControlOutcome outcome,
        string? reason)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(action);

        string? recordedReason = null;
        if (outcome != ControlOutcome.Succeeded)
        {
            var bounded = ControlAction.Bound(reason, ControlAuditConsts.MaxReasonLength);
            recordedReason = string.IsNullOrWhiteSpace(bounded) ? UnexplainedReason : bounded;
        }

        return new ControlAuditEntry(id, occurredAt, actor, action, outcome, recordedReason);
    }
}
