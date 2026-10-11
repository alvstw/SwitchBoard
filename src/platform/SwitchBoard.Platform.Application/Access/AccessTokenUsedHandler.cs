using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;

namespace SwitchBoard.Platform.Application.Access;

/// <summary>Keeps a token's "last used" instant current, off the request path and one event at a time.</summary>
public static class AccessTokenUsedHandler
{
    public static async Task Handle(AccessTokenUsed used, IAccessTokenRepository tokens, CancellationToken cancellation)
    {
        var found = await tokens.FindAsync(new AccessTokenId(used.TokenId), cancellation);

        // Several requests can announce the same use before the first is stored; only the first moves the instant.
        if (found.TryGetValue(out var token) && token.RecordUse(used.UsedAt))
        {
            await tokens.UpdateAsync(token, cancellation);
        }
    }
}
