namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// What of an entry its link is made over: every field a person can read in the trail, as the plain value the
/// store keeps it as. An entry gives its own; the store gives what it reads back, which need not be what was
/// recorded, and is why the two can be compared.
/// </summary>
/// <param name="Id">The entry's identity.</param>
/// <param name="OccurredAt">
/// The instant, in milliseconds since the Unix epoch in UTC. That is as finely as the store keeps an instant, so
/// what is finer than a millisecond is not part of what is linked.
/// </param>
/// <param name="ActorKind">How the actor proved who it is, as its number.</param>
/// <param name="ActorTokenId">The access token that authenticated the request; nothing for a local operator.</param>
/// <param name="ActorName">The actor's name.</param>
/// <param name="Action">The action that was attempted, as its number.</param>
/// <param name="Target">What the action was aimed at.</param>
/// <param name="PreviousValue">The value in effect before; nothing when none was observed.</param>
/// <param name="RequestedValue">The value asked for; nothing when the action takes none.</param>
/// <param name="Outcome">How the action ended, as its number.</param>
/// <param name="Reason">Why it did not succeed; nothing when it did.</param>
public readonly record struct AuditEntryContent(
    Guid Id,
    long OccurredAt,
    long ActorKind,
    Guid? ActorTokenId,
    string ActorName,
    long Action,
    string Target,
    string? PreviousValue,
    string? RequestedValue,
    long Outcome,
    string? Reason);
