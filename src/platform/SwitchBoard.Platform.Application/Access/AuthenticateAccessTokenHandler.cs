using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;
using Wolverine;

namespace SwitchBoard.Platform.Application.Access;

public static class AuthenticateAccessTokenHandler
{
    /// <summary>
    /// Answers whether a bearer token is valid right now. The handler itself only reads; when the token's
    /// "last used" instant is due for an update it says so with an event, and that write happens off the
    /// request path.
    /// </summary>
    public static async Task<(Result<AccessGrantDto, Error>, OutgoingMessages)> Handle(
        AuthenticateAccessToken query,
        IAccessTokenRepository tokens,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var events = new OutgoingMessages();

        // SECURITY INVARIANT: every refusal is the same error. A caller learns nothing about whether a token
        // was malformed, unknown, expired, or revoked.
        if (!AccessTokenCredential.Parse(query.BearerToken).TryGetValue(out var credential))
        {
            return (new UnauthenticatedError(), events);
        }

        var now = timeProvider.GetUtcNow();
        var found = await tokens.FindAsync(credential.TokenId, cancellation);
        if (!found.TryGetValue(out var token) || !token.Authenticates(credential.Secret, now))
        {
            return (new UnauthenticatedError(), events);
        }

        if (token.IsUseRecordDue(now))
        {
            events.Add(new AccessTokenUsed(token.Id.Value, now));
        }

        return (new AccessGrantDto(token.Id.Value, token.Name.Value, token.Permissions), events);
    }
}
