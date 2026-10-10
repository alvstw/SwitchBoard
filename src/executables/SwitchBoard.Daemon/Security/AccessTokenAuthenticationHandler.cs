using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using CSharpFunctionalExtensions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Application.Messaging;
using Wolverine;

namespace SwitchBoard.Daemon.Security;

/// <summary>Authenticates a request from the access token in its <c>Authorization: Bearer</c> header.</summary>
internal sealed class AccessTokenAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder,
    IMessageBus bus)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, loggerFactory, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // SECURITY INVARIANT: the header is the only place a token is accepted. Tokens in query strings or
        // cookies would end up in logs and browser history, and cookies would make the API reachable by
        // cross-site requests.
        if (!AuthenticationHeaderValue.TryParse(Request.Headers.Authorization.ToString(), out var header)
            || !string.Equals(header.Scheme, AccessTokenAuthentication.HeaderScheme, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(header.Parameter))
        {
            return AuthenticateResult.NoResult();
        }

        var authenticated = await bus.RequestAsync(new AuthenticateAccessToken(header.Parameter), Context.RequestAborted);
        if (!authenticated.TryGetValue(out var grant))
        {
            // One message for every refusal: a caller learns nothing about whether a token exists, has expired,
            // or was revoked.
            return AuthenticateResult.Fail("The access token is not valid.");
        }

        var identity = new ClaimsIdentity(Scheme.Name, ClaimTypes.Name, roleType: null);
        identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, grant.TokenId.ToString()));
        identity.AddClaim(new Claim(ClaimTypes.Name, grant.Name));
        identity.AddClaims(PermissionClaims.From(grant.Permissions));

        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }
}
