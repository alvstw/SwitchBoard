using SwitchBoard.Kernel.Domain;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// An immutable record that an actor attempted a control action and how it ended. An entry is appended and
/// never changed. The trail drops only its oldest entries, by its <see cref="AuditRetention"/>, and says how
/// many it has dropped. Where it is kept, every entry carries an <see cref="AuditLink"/> to the one before it,
/// so that one which was changed, removed, or moved shows.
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
        string? reason,
        Guid? requestId,
        Guid? operationId)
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
        RequestId = requestId;
        OperationId = operationId;
        EncodingVersion = 2;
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

    public Guid? RequestId { get; private set; }

    public Guid? OperationId { get; private set; }

    public int EncodingVersion { get; private set; }

    /// <summary>
    /// What of this entry its link in the trail is made over: every field a person can read of it. A field that
    /// is added to an entry is added here, and to the encoding in <see cref="AuditLink.Then"/>, which entries
    /// that already exist are never encoded by.
    /// </summary>
    public AuditEntryContent Content => new(
        Id.Value,
        OccurredAt.ToUnixTimeMilliseconds(),
        (long)ActorKind,
        ActorTokenId?.Value,
        ActorName,
        (long)Action,
        Target,
        PreviousValue,
        RequestedValue,
        (long)Outcome,
        Reason,
        RequestId,
        OperationId,
        EncodingVersion);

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
        string? reason,
        Guid? requestId = null,
        Guid? operationId = null)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(action);

        string? recordedReason = null;
        if (outcome != ControlOutcome.Succeeded)
        {
            var bounded = ControlAction.Bound(reason, ControlAuditConsts.MaxReasonLength);
            recordedReason = string.IsNullOrWhiteSpace(bounded) ? UnexplainedReason : bounded;
        }

        // SECURITY INVARIANT: recording never refuses an attempt or associates malformed correlation.
        // Only a complete validated pair is retained; unknown identifiers stay absent.
        var validCorrelation = AuditEntryContent.HasValidCorrelation(requestId, operationId);
        return new ControlAuditEntry(id, occurredAt, actor, action, outcome, recordedReason,
            validCorrelation ? requestId : null, validCorrelation ? operationId : null);
    }
}
