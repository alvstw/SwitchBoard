using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Http;

// SECURITY INVARIANT: PRES-LISTENER-BOUNDS
// The caller cannot select a trace identity or attach baggage to work dispatched by this program.
internal sealed class NoTraceContext : DistributedContextPropagator
{
    public override IReadOnlyCollection<string> Fields => Array.Empty<string>();
    public override void Inject(Activity? activity, object? carrier, PropagatorSetterCallback? setter) { }
    public override void ExtractTraceIdAndState(object? carrier, PropagatorGetterCallback? getter,
        out string? traceId, out string? traceState) => (traceId, traceState) = (null, null);
    public override IEnumerable<KeyValuePair<string, string?>>? ExtractBaggage(
        object? carrier, PropagatorGetterCallback? getter) => null;
}

internal sealed record RouteAccess(AccessPermission? Required, bool LargeBody, bool AcceptsBody);
internal sealed record Caller(ActorDto Actor, BrowserSessionDto? Session);

internal sealed class SecurityMiddleware(
    SwitchBoardRuntime runtime,
    bool sandbox,
    DashboardStaticAssets? dashboard = null,
    RefusalLog? refusals = null)
{
    internal const string CookieName = "__Host-sb_session";
    internal const int SmallBodyLimit = 64 * 1024;
    internal const int ConfigBodyLimit = 4 * 1024 * 1024;
    private const string HostName = "switchboard.localhost";

    internal async Task InvokeAsync(HttpContext http, RequestDelegate next)
    {
        var headers = http.Response.Headers;
        headers.ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        headers.XFrameOptions = "DENY";
        headers.CacheControl = "no-store";
        try
        {
            var route = http.GetEndpoint()?.Metadata.GetMetadata<RouteAccess>();
            var request = http.Request;
            var port = http.Connection.LocalPort;
            var host = request.Headers.Host.ToString();
            if (!request.IsHttps || !(host == HostName || host == $"{HostName}:{port}" ||
                sandbox && (host == $"127.0.0.1:{port}" || host == $"[::1]:{port}")))
            {
                refusals?.Record(RefusalReason.InvalidHost);
                await FailAsync(http, new ProtocolViolationError("Invalid HTTPS host."));
                return;
            }

            // SECURITY INVARIANT: INV-AUTH-SEPARATION
            // Reject ambiguity even on anonymous endpoints and even if one credential is invalid.
            var hasSession = request.Cookies.ContainsKey(CookieName);
            if (hasSession && request.Headers.ContainsKey("Authorization"))
            {
                refusals?.Record(RefusalReason.MixedAuth);
                await FailAsync(http, new ProtocolViolationError("Supply only one authentication method."));
                return;
            }

            var mutation = !HttpMethods.IsGet(request.Method);
            if (mutation && request.Headers.TryGetValue("Origin", out var origin) &&
                (origin.Count != 1 || !(origin[0] == (port == 443 ? $"https://{HostName}" : $"https://{HostName}:{port}") ||
                    sandbox && origin[0] == $"https://127.0.0.1:{port}")))
            {
                refusals?.Record(RefusalReason.ForbiddenOrigin);
                await FailAsync(http, new ForbiddenError("Origin refused."));
                return;
            }

            if (route is null)
            {
                // Anonymous bundle reads share the HTTPS guards but can never replace a routed endpoint.
                if (http.GetEndpoint() is null && dashboard is not null && await dashboard.TryServeAsync(http)) return;
                refusals?.Record(RefusalReason.RouteNotFound);
                await FailAsync(http, new NotFoundError("Route not found."));
                return;
            }

            var limit = route.LargeBody ? ConfigBodyLimit : SmallBodyLimit;
            if (http.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } body)
                body.MaxRequestBodySize = limit;
            if (request.ContentLength > limit)
            {
                refusals?.Record(RefusalReason.BodyTooLarge);
                await FailAsync(http, new ProtocolViolationError("Request body too large."), 413);
                return;
            }

            if (route.Required is { } permission)
            {
                var caller = await AuthenticateAsync(request, http.RequestAborted);
                if (caller is null)
                {
                    refusals?.Record(RefusalReason.Unauthorized);
                    await FailAsync(http, new UnauthorizedError("Valid credentials required."));
                    return;
                }

                if (caller.Session is { } session && mutation &&
                    (!request.Headers.TryGetValue("X-SwitchBoard-Csrf", out var csrf) || csrf.Count != 1 ||
                     csrf[0] is not { } token || !runtime.ValidateCsrf(session.SessionId, token)))
                {
                    refusals?.Record(RefusalReason.InvalidCsrf);
                    await FailAsync(http, new ForbiddenError("Invalid session CSRF token."));
                    return;
                }

                if (!HasPermission(caller.Actor, permission))
                {
                    var declaredRoute = (http.GetEndpoint() as RouteEndpoint)?.RoutePattern.RawText;
                    refusals?.Record(RefusalReason.InsufficientPermission, caller.Actor.Identifier, declaredRoute);
                    await FailAsync(http, new ForbiddenError("Insufficient permission."));
                    return;
                }
                http.Features.Set(caller);
            }
            if (!route.AcceptsBody && http.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true)
            {
                _ = await JsonSerializer.DeserializeAsync(request.Body, DaemonHttpJsonContext.Default.EmptyRequest,
                    http.RequestAborted) ?? throw new JsonException();
            }
            await next(http);
        }
        catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested) { }
        catch (BadHttpRequestException error) when (!http.Response.HasStarted)
        {
            refusals?.Record(error.StatusCode == 413 ? RefusalReason.BodyTooLarge : RefusalReason.InvalidRequest);
            await FailAsync(http, new ProtocolViolationError("Invalid request body."), error.StatusCode);
        }
        catch (JsonException) when (!http.Response.HasStarted)
        {
            refusals?.Record(RefusalReason.InvalidRequest);
            await FailAsync(http, new ProtocolViolationError("Invalid JSON request."));
        }
        catch (Exception)
        {
            if (http.Response.HasStarted) http.Abort();
            else await FailAsync(http, new InternalError("Request failed."));
        }
    }

    private static bool HasPermission(ActorDto actor, AccessPermission required) =>
        Enum.IsDefined(actor.Permission) && actor.Permission >= required;

    // A production browser session cannot outlive its local operator's authority.
    internal bool IsCurrentOperator(ActorDto owner) => sandbox ||
        owner.Kind == ActorKind.LocalOperator && owner.Identifier.StartsWith("uid:", StringComparison.Ordinal) &&
        uint.TryParse(owner.Identifier.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out var uid) &&
        ControlPeerAuthenticator.IsOperator(uid, allowOwnUid: false);

    internal async ValueTask<Caller?> AuthenticateAsync(HttpRequest request, CancellationToken ct)
    {
        var bus = runtime.Bus;
        if (request.Cookies.TryGetValue(CookieName, out var sessionId))
        {
            var session = await bus.SendAsync(new GetBrowserSessionQuery(sessionId), ct);
            if (session.IsFailure) return null;
            var owner = session.Value.Actor;
            return IsCurrentOperator(owner) ? new(owner, session.Value) : null;
        }
        var header = request.Headers.Authorization;
        if (header.Count != 1 || header[0] is not { } value ||
            !value.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return null;
        var actor = await bus.SendAsync(new AuthenticateBearerTokenQuery(value[7..]), ct);
        return actor.IsSuccess ? new(actor.Value, null) : null;
    }

    internal static Task FailAsync(HttpContext http, Error error, int? status = null)
    {
        http.Response.StatusCode = status ?? error.Code switch
        {
            ErrorCode.InvalidValue or ErrorCode.ValidationFailed or ErrorCode.ProtocolViolation => 400,
            ErrorCode.Unauthorized => 401,
            ErrorCode.Forbidden or ErrorCode.SecurityViolation => 403,
            ErrorCode.NotFound => 404,
            ErrorCode.Conflict or ErrorCode.InventoryNotAsSeen or ErrorCode.NothingReadToApprove => 409,
            ErrorCode.GeodataRequired or ErrorCode.BusinessRule => 422,
            ErrorCode.Timeout => 504,
            ErrorCode.Unavailable => 503,
            _ => 500,
        };
        if (http.Response.StatusCode == 413 &&
            (HttpProtocol.IsHttp11(http.Request.Protocol) || HttpProtocol.IsHttp10(http.Request.Protocol)))
        {
            http.Response.Headers.Connection = "close";
        }

        var message = http.Response.StatusCode == 500 ? "Request failed." : error.Message;
        return http.Response.WriteAsJsonAsync(new ErrorResponse(error.Code, message),
            DaemonHttpJsonContext.Default.ErrorResponse, contentType: null, http.RequestAborted);
    }
}
