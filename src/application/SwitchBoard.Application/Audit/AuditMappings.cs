using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Audit;

internal static class AuditMappings
{
    private const string UnidentifiedName = "unidentified";

    /// <summary>
    /// Turns the actor a host supplied into the domain's. This never refuses: the audit trail must be able to
    /// record an attempt even when the host described its caller badly, so an unusable name is recorded as
    /// unidentified rather than dropped. A kind that contradicts its own data is a host defect and throws.
    /// </summary>
    public static Actor ToDomain(this ActorDto actor)
    {
        ArgumentNullException.ThrowIfNull(actor);

        var name = ControlAction.Bound(actor.Name?.Trim(), ControlAuditConsts.MaxActorNameLength);
        if (string.IsNullOrWhiteSpace(name))
        {
            name = UnidentifiedName;
        }

        var created = actor.Kind switch
        {
            ActorKind.AccessToken when actor.TokenId is { } tokenId => Actor.ForAccessToken(new AccessTokenId(tokenId), name),
            ActorKind.LocalOperator when actor.TokenId is null => Actor.ForLocalOperator(name),
            _ => throw new ArgumentException("The actor does not describe a recognised way of authenticating.", nameof(actor)),
        };

        return created.Value;
    }

    public static ControlAuditEntryDto ToDto(this ControlAuditEntry entry) => new(
        entry.Id.Value,
        entry.OccurredAt,
        new ActorDto(entry.ActorKind, entry.ActorTokenId?.Value, entry.ActorName),
        entry.Action,
        entry.Target,
        entry.PreviousValue,
        entry.RequestedValue,
        entry.Outcome,
        entry.Reason);
}
