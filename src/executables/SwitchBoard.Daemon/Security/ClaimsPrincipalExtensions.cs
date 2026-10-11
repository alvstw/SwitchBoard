using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Security;

internal static class ClaimsPrincipalExtensions
{
    /// <summary>The authenticated token holder, as the actor the application records in the audit trail.</summary>
    public static ActorDto ToActor(this ClaimsPrincipal user) => user.TryGetAccessToken(out var tokenId, out var name)
        ? new ActorDto(ActorKind.AccessToken, tokenId, name)
        : throw new InvalidOperationException("The request was not authenticated with an access token.");

    /// <summary>The id and the name of the access token a request was authenticated with, when it was.</summary>
    public static bool TryGetAccessToken(this ClaimsPrincipal user, out Guid tokenId, [NotNullWhen(true)] out string? name)
    {
        name = user.FindFirstValue(ClaimTypes.Name);
        return Guid.TryParse(user.FindFirstValue(ClaimTypes.NameIdentifier), out tokenId) && name is { Length: > 0 };
    }
}
