namespace SwitchBoard.Application.Contracts.Access;

/// <param name="BearerToken">The full secret-bearing token. It is returned only here and cannot be recovered.</param>
public sealed record IssuedAccessTokenDto(AccessTokenDto Token, string BearerToken)
{
    // SECURITY INVARIANT: the response to issuing a token carries the secret, so it never prints it.
    public override string ToString() => $"{nameof(IssuedAccessTokenDto)} {{ Token = {Token}, BearerToken = [redacted] }}";
}
