using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;

namespace SwitchBoard.Platform.Application.Access;

public sealed class AccessHandlers(
    IAccessTokenRepository tokens,
    BrowserSessionService sessions,
    IMessageBus bus,
    TimeProvider clock)
{
    public async ValueTask<Result<IReadOnlyList<AccessTokenDto>>> ListAsync(
        ListAccessTokensQuery query, CancellationToken cancellationToken = default)
    {
        var result = await tokens.ListAsync(cancellationToken);
        return result.Map<IReadOnlyList<AccessTokenDto>>(static values => values.Select(ToDto).ToArray());
    }

    public async ValueTask<Result<ActorDto>> AuthenticateBearerAsync(
        AuthenticateBearerTokenQuery query, CancellationToken cancellationToken = default)
    {
        if (query.PlaintextToken is not { Length: AccessSecrets.Length + 3 } secret ||
            !secret.StartsWith("sb_", StringComparison.Ordinal))
        {
            return Unauthorized();
        }

        var hash = Hash(secret);
        var found = await tokens.FindByHashAsync(hash, cancellationToken);
        if (found.IsFailure)
        {
            return found.Error;
        }

        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // Compare a full digest even on a miss. The same refusal covers all invalid credentials.
        var token = found.Value;
        var matches = AccessSecrets.EqualsFixedTime(hash.Value, token?.TokenHash.Value ?? MissingHash);
        if (!matches || token is null || !token.IsActiveAt(clock.GetUtcNow()) || !Enum.IsDefined(token.Permission))
        {
            return Unauthorized();
        }

        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // Use a disjoint token:<uuid> actor namespace so token labels can never collide with LocalOperator uid:<n>.
        return new ActorDto(ActorKind.AccessToken, $"token:{token.Id.Value:D}", token.Permission);
    }

    public async ValueTask<Result<IssuedAccessTokenDto>> IssueAsync(
        IssueAccessTokenCommand command, CancellationToken cancellationToken = default)
    {
        var label = AccessTokenLabel.Create(command.Label);
        if (label.IsFailure)
        {
            return label.Error;
        }

        var count = await tokens.CountActiveAsync(clock.GetUtcNow(), cancellationToken);
        if (count.IsFailure)
        {
            return count.Error;
        }

        // The store also enforces this cap at commit for competing issuers.
        if (count.Value >= AccessLimits.MaxActiveTokens)
        {
            return new BusinessRuleError("The active access token limit has been reached.");
        }

        var secret = "sb_" + AccessSecrets.Generate();
        var issued = AccessToken.Issue(label.Value, Hash(secret), command.Permission, command.ExpiresAtUtc, clock);
        if (issued.IsFailure)
        {
            return issued.Error;
        }

        var (token, issuedEvent) = issued.Value;
        var saved = await tokens.SaveAsync(token, cancellationToken);
        if (saved.IsFailure)
        {
            return saved.Error;
        }

        await bus.PublishAsync(issuedEvent, CancellationToken.None);
        return new IssuedAccessTokenDto(ToDto(token), secret);
    }

    public async ValueTask<UnitResult> RevokeAsync(
        RevokeAccessTokenCommand command, CancellationToken cancellationToken = default)
    {
        var id = AccessTokenId.Create(command.TokenId);
        if (id.IsFailure)
        {
            return id.Error;
        }

        var found = await tokens.FindByIdAsync(id.Value, cancellationToken);
        if (found.IsFailure)
        {
            return found.Error;
        }

        if (found.Value is not { } token)
        {
            return new NotFoundError("Access token not found.");
        }

        var revoked = token.Revoke(clock);
        if (revoked.IsFailure)
        {
            return revoked.Error;
        }

        var saved = await tokens.SaveAsync(token, cancellationToken);
        if (saved.IsSuccess)
        {
            await bus.PublishAsync(revoked.Value, CancellationToken.None);
        }

        return saved;
    }

    public ValueTask<Result<IssuedLoginNonceDto>> IssueNonceAsync(
        IssueLoginNonceCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(sessions.IssueLoginNonce(command.Actor));
    }

    public ValueTask<Result<BrowserSessionDto>> ExchangeNonceAsync(
        ExchangeLoginNonceCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(sessions.ExchangeLoginNonce(command.Nonce));
    }

    public ValueTask<Result<BrowserSessionDto>> GetSessionAsync(
        GetBrowserSessionQuery query, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(sessions.GetSession(query.SessionId));
    }

    public ValueTask<UnitResult> LogoutSessionAsync(
        LogoutBrowserSessionCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(sessions.LogoutSession(command.SessionId));
    }

    private static readonly string MissingHash = new('0', AccessLimits.TokenHashHexLength);

    private static UnauthorizedError Unauthorized() => new("A valid access token is required.");

    private static AccessTokenHash Hash(string secret) => AccessTokenHash.Create(AccessSecrets.Hash(secret)).Value;

    private static AccessTokenDto ToDto(AccessToken token) =>
        new(token.Id.Value, token.Label.Value, token.Permission, token.CreatedAtUtc, token.ExpiresAtUtc, token.RevokedAtUtc);
}
