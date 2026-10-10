using System.Security.Claims;
using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Daemon.Security;

internal static class ClaimsPrincipalExtensions
{
    /// <summary>The authenticated token holder, as the actor the application records in the audit trail.</summary>
    public static ActorDto ToActor(this ClaimsPrincipal user)
    {
        if (!Guid.TryParse(user.FindFirstValue(ClaimTypes.NameIdentifier), out var tokenId)
            || user.FindFirstValue(ClaimTypes.Name) is not { Length: > 0 } name)
        {
            throw new InvalidOperationException("The request was not authenticated with an access token.");
        }

        return new ActorDto(ActorKind.AccessToken, tokenId, name);
    }
}
