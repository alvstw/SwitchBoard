using CSharpFunctionalExtensions;
using SwitchBoard.Application.Audit;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Domain.Access;
using SwitchBoard.Shared.Results;
using Wolverine;

namespace SwitchBoard.Application.Access;

public static class IssueAccessTokenHandler
{
    public static async Task<(Result<IssuedAccessTokenDto, Error>, OutgoingMessages)> Handle(
        IssueAccessToken command,
        ControlActionTrace trace,
        IAccessTokenRepository tokens,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var now = timeProvider.GetUtcNow();
        var id = AccessTokenId.New(now);
        var credential = AccessTokenCredential.Create(id);
        var events = new OutgoingMessages();

        var issued = await AccessTokenName.Create(command.Name)
            .Bind(name => AccessToken.Issue(
                id,
                name,
                command.Permissions,
                credential.Secret.ComputeDigest(),
                now,
                command.Lifetime))
            .Tap(token => tokens.AddAsync(token, cancellation))
            .Tap(token => events.Add(token.ToIssuedEvent()))
            .Map(token => new IssuedAccessTokenDto(token.ToDto(now), credential.Reveal()));

        return (trace.Complete(issued), events);
    }
}
