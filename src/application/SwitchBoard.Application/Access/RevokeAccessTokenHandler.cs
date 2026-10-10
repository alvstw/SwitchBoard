using CSharpFunctionalExtensions;
using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Domain.Access;
using SwitchBoard.Shared.Results;
using Wolverine;

namespace SwitchBoard.Application.Access;

public static class RevokeAccessTokenHandler
{
    public static async Task<(Result<AccessTokenDto, Error>, OutgoingMessages)> Handle(
        RevokeAccessToken command,
        ControlActionTrace trace,
        IAccessTokenRepository tokens,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();
        var id = new AccessTokenId(command.TokenId);
        var events = new OutgoingMessages();

        var found = await tokens.FindAsync(id, cancellation);
        var revoked = await found
            .ToResult<AccessToken, Error>(new NotFoundError("Access token", id.ToString()))
            .Tap(token => trace.ObservePreviousValue(token.StatusAt(now).ToString()))
            .Tap(async token =>
            {
                // Revoking an already revoked token changes nothing, so nothing is stored or announced.
                if (token.Revoke(now).TryGetValue(out var revokedEvent))
                {
                    await tokens.UpdateAsync(token, cancellation);
                    events.Add(revokedEvent);
                }
            })
            .Map(token => token.ToDto(now));

        return (trace.Complete(revoked), events);
    }
}
