using System.Net.Http.Headers;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Text.Encodings.Web;
using FastEndpoints;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using Wolverine;

namespace SwitchBoard.Daemon.Security;

/// <summary>Authenticates a request from the access token in its <c>Authorization: Bearer</c> header.</summary>
// SECURITY INVARIANT: the framework is handed no log here. Given one, it writes a line under this handler's
// name for every request without a token, every token that is not valid, and every request that lacks a
// permission, at the level the daemon ships with. What is refused is counted instead, in RefusalLog.
internal sealed class AccessTokenAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    UrlEncoder encoder,
    IMessageBus bus,
    RefusalLog refusals)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, NullLoggerFactory.Instance, encoder)
{
    private const string NoRoute = "an address that is no route";

    // The routes are the daemon's own and few. Each is put into words once, not for every request refused at it.
    private static readonly ConditionalWeakTable<Endpoint, string> Routes = [];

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

    /// <summary>The request is answered 401: it carried no token, or one that is not valid.</summary>
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // What was decided about this request's token when it arrived. It is not worked out a second time.
        var authenticated = await HandleAuthenticateOnceSafeAsync();
        if (authenticated.Failure is null)
        {
            refusals.WithoutToken();
        }
        else
        {
            refusals.WithInvalidToken();
        }

        await base.HandleChallengeAsync(properties);
    }

    /// <summary>The request is answered 403: its token is valid and does not carry what the route demands.</summary>
    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        var endpoint = Context.GetEndpoint();
        if (Context.User.TryGetAccessToken(out var tokenId, out var tokenName))
        {
            var demanded = endpoint?.Metadata.GetMetadata<EndpointDefinition>()?.AllowedPermissions;
            refusals.LackingPermission(tokenId, tokenName, PermissionClaims.Lacked(Context.User, demanded), RouteOf(endpoint));
        }
        else
        {
            // Nothing but a valid token is forbidden anything. Were it ever otherwise, it is still a refusal.
            refusals.WithoutToken();
        }

        return base.HandleForbiddenAsync(properties);
    }

    // The route as the daemon declares it, with its method. Never the address the caller sent: that is theirs
    // to choose, and this goes into the log.
    private static string RouteOf(Endpoint? endpoint) => endpoint is null
        ? NoRoute
        : Routes.GetValue(endpoint, static declared =>
        {
            var template = (declared as RouteEndpoint)?.RoutePattern.RawText;
            if (string.IsNullOrEmpty(template))
            {
                return NoRoute;
            }

            return declared.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods is [var method]
                ? $"{method} {template}"
                : template;
        });
}
