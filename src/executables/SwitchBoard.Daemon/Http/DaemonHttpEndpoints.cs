using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using SwitchBoard.Composition;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Http;

internal sealed class DaemonHttpEndpoints(WebApplication app, SwitchBoardRuntime runtime, TimeProvider clock,
    SecurityMiddleware security)
{
    private static readonly CookieOptions SessionCookie = new()
    {
        Path = "/",
        Secure = true,
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
    };

    internal void Map()
    {
        Route("GET", "/health", null, http => JsonAsync(http, new HealthResponse("ok")));
        Route("POST", "/v1/platform/auth/exchange", null, ExchangeAsync, acceptsBody: true);
        Route("POST", "/v1/platform/auth/logout", Observe, LogoutAsync);
        Route("GET", "/v1/platform/auth/me", Observe, http =>
        {
            var caller = http.Features.GetRequiredFeature<Caller>();
            return JsonAsync(http, IdentityResponse.From(caller));
        });
        Route("GET", "/v1/events/stream", Observe, http => EventStream.ServeAsync(http, runtime,
            http.Features.GetRequiredFeature<Caller>().Actor.Permission, security, clock, app.Lifetime.ApplicationStopping));

        Map("GET", "/v1/platform/tokens", Administer, r => r.Send(new ListAccessTokensQuery()));
        Map("DELETE", "/v1/platform/tokens/{id}", Administer, (r, http) =>
            TryUuid7(http, "id", out var id)
                ? r.Send(new RevokeAccessTokenCommand(id, r.Context))
                : Invalid("Expected a token UUIDv7."));
        Map("GET", "/v1/platform/audit", Observe, (r, http) =>
            r.Send(new QueryAuditLogQuery(Number(http, "afterSequence", 0), Limit(http, 100)), Projection(r).Audit));
        Map("POST", "/v1/platform/audit/verify", Administer, r => r.Send(new VerifyAuditChainCommand()));
        Map("GET", "/v1/platform/transitions", Observe, (r, http) =>
            r.Send(new QueryFsmTransitionsQuery(
                    Query(http, "machine") ?? Query(http, "machineName"),
                    Limit(http, 100),
                    Flag(http, "changesOnly")),
                Projection(r).Transitions));
        Map("GET", "/v1/platform/update/status", Observe, r => r.Send(new GetUpdateStatusQuery(), Projection(r).Snapshot));
        Map("POST", "/v1/platform/update/check", Administer, r => r.Send(new CheckForUpdateCommand(), Projection(r).Snapshot));
        Map("GET", "/v1/platform/preferences", Observe, r => r.Send(new GetUserPreferencesQuery(), Projection(r).Snapshot));
        Body<UpdatePreferencesRequest>("PUT", "/v1/platform/preferences", Administer, (r, body) =>
            r.Send(new UpdateUserPreferencesCommand(body.TimeZone, r.Context), Projection(r).Snapshot));

        Map("GET", "/v1/network/status", Observe, r => r.Send(new GetNetworkStatusQuery(), Projection(r).Snapshot));
        Map("POST", "/v1/network/engine/start", Operate, r => r.Send(new StartEngineCommand(r.Context)));
        Map("POST", "/v1/network/engine/stop", Operate, r => r.Send(new StopEngineCommand(r.Context)));
        Map("POST", "/v1/network/engine/reload", Operate, r => r.Send(new ReloadEngineCommand(r.Context)));
        Map("POST", "/v1/network/engine/restart", Operate, r => r.Send(new RestartEngineCommand(r.Context)));

        Map("GET", "/v1/network/config", Observe, r => r.Send(new GetNetworkConfigQuery(r.Permission), Projection(r).Config));
        Map("GET", "/v1/network/config/revisions", Observe, (r, http) =>
            r.Send(new ListConfigRevisionsQuery(Limit(http, 50)), Projection(r).Revisions));
        Map("GET", "/v1/network/config/revisions/{revisionNumber}", Administer, (r, http) =>
            long.TryParse((string?)http.Request.RouteValues["revisionNumber"], NumberStyles.None,
                CultureInfo.InvariantCulture, out var revision) && revision > 0
                ? r.Send(new GetConfigRevisionDetailQuery(revision), Projection(r).Revision)
                : Invalid("Expected a positive revision number."));
        Map("GET", "/v1/network/config/operations/{operationId}", Observe, (r, http) =>
            TryUuid7(http, "operationId", out var id)
                ? r.Send(new GetConfigOperationQuery(id), Projection(r).Operation)
                : Invalid("Expected an operation UUIDv7."));
        Map("GET", "/v1/network/config/operations/by-key/{clientRequestKey}", Administer, (r, http) =>
            r.Send(new GetConfigOperationByKeyQuery(r.Context.Actor.Identifier,
                (string)http.Request.RouteValues["clientRequestKey"]!), Projection(r).Operation));
        Map("PUT", "/v1/network/config", Administer, async (r, http) =>
        {
            var body = await ReadAsync<ApplyConfigRequest>(http);
            var key = RequestKey(http, body.ClientRequestKey);
            if (body.ExpectedActiveRevision is not >= 0 || string.IsNullOrWhiteSpace(key))
                return new InvalidValueError("Expected a nonnegative active revision and a client request key.");
            var command = r.BeginApplyCommand(HttpProjection.Candidate(body) with { ClientRequestKey = key });
            return await r.Send(command, result => Accepted(http, result));
        }, large: true, acceptsBody: true);
        Map("POST", "/v1/network/config/rollback", Administer, async (r, http) =>
        {
            var body = await ReadAsync<RollbackRequest>(http);
            var key = RequestKey(http, body.ClientRequestKey);
            if (body.ExpectedActiveRevision is not >= 0 || body.TargetRevision is not > 0 || string.IsNullOrWhiteSpace(key))
                return new InvalidValueError("Expected an active revision, a positive rollback target and a client request key.");
            return await r.Send(r.BeginRollbackCommand(body with { ClientRequestKey = key }), result => Accepted(http, result));
        }, acceptsBody: true);
        Body<ValidateConfigRequest>("POST", "/v1/network/config/validate", Administer, (r, body) =>
        {
            var candidate = HttpProjection.Candidate(body);
            return r.Send(new ValidateNetworkConfigCommand(candidate.CanonicalSnapshotJson,
                candidate.NewSecretPayloads, candidate.SecretChanges), HttpProjection.Validation);
        }, large: true);
        Map("POST", "/v1/network/config/export", Administer, async r =>
            (await r.Export()).Map(HttpProjection.PublicSnapshot));
        Body<ImportConfigRequest>("POST", "/v1/network/config/import", Administer, (r, body) =>
            r.Send(new ImportNetworkConfigCommand(body.RawEngineConfigPayload), HttpProjection.ImportPreview), large: true);
        Map("GET", "/v1/network/geodata", Observe, r => r.Send(new GetGeodataStatusQuery(), Projection(r).Snapshot));
        Body<FetchRequest>("POST", "/v1/network/geodata/fetch", Administer, (r, body) => r.Fetch(body));
        Body<ImportRequest>("POST", "/v1/network/geodata/import", Administer, (r, body) => r.Import(body));
        Map("GET", "/v1/network/providers", Observe, r => r.Send(new GetProvidersStatusQuery(), Projection(r).Snapshot));
        Body<SyncRequest>("POST", "/v1/network/providers/sync", Administer, (r, body) =>
            r.Send(new SyncProviderCommand(body.Kind, body.ProviderName, body.SourceUri, body.ExpectedSha256Hex, r.Context)));

        Map("GET", "/v1/network/routing/map", Observe, (r, http) =>
            r.Send(new GetRoutingMapQuery(r.Permission, Query(http, "cursor"), Limit(http, 200)), Projection(r).Snapshot));
        Body<RouteTraceRequestDto>("POST", "/v1/network/routing/trace", Administer, (r, body) =>
            r.Send(new TraceRouteCommand(HttpProjection.Candidate(body))), large: true);
        Map("GET", "/v1/network/routing/groups", Observe, r => r.Send(new ListProxyGroupsQuery()));
        Map("PUT", "/v1/network/routing/groups/{group}/select", Operate, async (r, http) =>
        {
            var body = await ReadAsync<SelectRequest>(http);
            return await r.Send(new SelectProxyDetailedCommand((string)http.Request.RouteValues["group"]!,
                body.ProxyName, r.Context));
        }, acceptsBody: true);
        Map("GET", "/v1/network/routing/global", Observe, r => r.Send(new GetGlobalRoutingQuery(), Projection(r).Snapshot));
        Body<SelectGlobalTargetRequest>("PUT", "/v1/network/routing/global", Operate, (r, body) =>
            r.Send(new SelectGlobalTargetCommand(body.Target, r.Context)));
        Body<TestExitDelayCommand>("POST", "/v1/network/routing/delay", Operate, (r, body) => r.Send(body));
        Map("GET", "/v1/network/recovery", Observe, r => r.Send(new GetRecoveryStatusQuery(), Projection(r).Snapshot));
        Body<ModeRequest>("PUT", "/v1/network/recovery/mode", Administer, (r, body) => r.Mode(body));
        Map("POST", "/v1/network/recovery/reset-circuit", Administer, r => r.Send(new ResetRecoveryCircuitCommand(r.Context)));
        Map("GET", "/v1/network/guard", Observe, r => r.Send(new GetGuardStatusQuery(), Projection(r).Snapshot));
        Map("POST", "/v1/network/guard/unseal", Operate, r => r.Send(new UnsealGuardCommand(r.Context)));
        Map("GET", "/v1/network/routes", Observe, r => r.Send(new GetRoutesQuery(r.Permission), Projection(r).Routes));
        Map("POST", "/v1/network/leak-audit", Observe, r => r.Send(new RunLeakAuditCommand(r.Permission), Projection(r).LeakAudit));

        Map("GET", "/v1/machine/posture", Observe, r => r.Send(new GetMachinePostureQuery(r.Permission), Projection(r).Snapshot));
        Map("POST", "/v1/machine/posture/scan", Operate, r => r.Send(new ScanMachinePostureCommand(r.Permission)));
        // SECURITY INVARIANT: INV-ROOT-ANCHORS
        // Only comparison and scanning are reachable here. Preparation requires an authenticated local operator.
        Map("GET", "/v1/machine/tampering", Administer, r => r.Send(new GetMachineTamperingQuery(), Projection(r).Snapshot));
        Map("GET", "/v1/machine/tampering/sets/{set}/members", Administer, (r, http) =>
            TryWatchedSet(http, "set", out var set)
                ? r.Send(new GetWatchedSetMembersQuery(set, Query(http, "cursor"),
                    Limit(http, TamperingLimits.DefaultMembersPageLimit)), Projection(r).Snapshot)
                : Invalid("Expected a known watched set."));
        Map("POST", "/v1/machine/tampering/scan", Administer, r => r.Send(new ScanMachineTamperingCommand()));
    }

    private HttpProjection Projection(DaemonRequest request) => new(request.Permission, runtime.Events.CurrentWatermark);

    private static ValueTask<Result<string>> Invalid(string message) =>
        ValueTask.FromResult<Result<string>>(new InvalidValueError(message));

    private static bool TryUuid7(HttpContext http, string name, out Guid id) =>
        Guid.TryParseExact((string?)http.Request.RouteValues[name], "D", out id)
        && id.Version == 7 && (id.Variant & 12) == 8;

    private static bool TryWatchedSet(HttpContext http, string name, out WatchedSet set)
    {
        set = default;
        var raw = (string?)http.Request.RouteValues[name];
        return raw is not null
            && Enum.TryParse(raw, ignoreCase: false, out set)
            && Enum.IsDefined(set)
            && string.Equals(Enum.GetName(set), raw, StringComparison.Ordinal);
    }

    private static string? Query(HttpContext http, string name) =>
        !http.Request.Query.TryGetValue(name, out var values) ? null :
        values.Count == 1 ? values[0] : throw new BadHttpRequestException("Duplicate query parameter.");

    private static string? RequestKey(HttpContext http, string? bodyKey)
    {
        if (bodyKey is not null || !http.Request.Headers.TryGetValue("Idempotency-Key", out var keys)) return bodyKey;
        return keys.Count == 1 ? keys[0] : throw new BadHttpRequestException("Duplicate idempotency key.");
    }

    private static string Accepted(HttpContext http, ConfigApplyResultDto result)
    {
        var json = HttpProjection.Json(result);
        http.Response.StatusCode = StatusCodes.Status202Accepted;
        http.Response.Headers.Location = $"/v1/network/config/operations/{result.OperationId:D}";
        return json;
    }

    private void Route(string method, string path, AccessPermission? access, RequestDelegate action,
        bool large = false, bool acceptsBody = false) =>
        app.MapMethods(path, [method], action).WithMetadata(new RouteAccess(access, large, acceptsBody));

    private void Map(string method, string path, AccessPermission access, Func<DaemonRequest, ValueTask<Result<string>>> action) =>
        Map(method, path, access, (request, _) => action(request));

    private void Body<T>(string method, string path, AccessPermission access,
        Func<DaemonRequest, T, ValueTask<Result<string>>> action, bool large = false) where T : class =>
        Map(method, path, access, async (request, http) =>
            await action(request, await ReadAsync<T>(http)), large, acceptsBody: true);

    private void Map(string method, string path, AccessPermission access,
        Func<DaemonRequest, HttpContext, ValueTask<Result<string>>> action, bool large = false, bool acceptsBody = false) =>
        Route(method, path, access, async http =>
        {
            var actor = http.Features.GetRequiredFeature<Caller>().Actor;
            var now = clock.GetUtcNow();
            var context = new ControlActionContext(actor, Guid.CreateVersion7(now).ToString("D"), now);
            var result = await action(new DaemonRequest(runtime.Bus, context, http.RequestAborted), http);
            if (result.IsFailure)
            {
                await SecurityMiddleware.FailAsync(http, result.Error);
                return;
            }
            http.Response.ContentType = "application/json; charset=utf-8";
            await http.Response.WriteAsync(result.Value, http.RequestAborted);
        }, large, acceptsBody);

    private static async ValueTask<T> ReadAsync<T>(HttpContext http) where T : class =>
        await JsonSerializer.DeserializeAsync(http.Request.Body, DaemonHttpJsonContext.For<T>(), http.RequestAborted)
            ?? throw new JsonException();

    private static Task JsonAsync<T>(HttpContext http, T value) =>
        http.Response.WriteAsJsonAsync(value, DaemonHttpJsonContext.For<T>(), contentType: null, http.RequestAborted);

    private static long Number(HttpContext http, string key, long fallback)
    {
        if (!http.Request.Query.TryGetValue(key, out var value)) return fallback;
        if (value.Count != 1 || !long.TryParse(value[0], NumberStyles.None, CultureInfo.InvariantCulture, out var parsed))
            throw new BadHttpRequestException("Invalid query parameter.");
        return parsed;
    }

    private static int Limit(HttpContext http, int fallback) =>
        Number(http, "limit", fallback) is > 0 and <= int.MaxValue and var limit
            ? (int)limit : throw new BadHttpRequestException("Invalid limit.");

    private static bool Flag(HttpContext http, string key) => Query(http, key) switch
    {
        null or "false" => false,
        "true" => true,
        _ => throw new BadHttpRequestException("Invalid boolean query parameter."),
    };

    private async Task ExchangeAsync(HttpContext http)
    {
        if (http.Request.Headers.ContainsKey("Authorization"))
        {
            await SecurityMiddleware.FailAsync(http, new ProtocolViolationError("Expected a login nonce only."));
            return;
        }
        var input = await ReadAsync<LoginRequest>(http);
        var result = await runtime.Bus.SendAsync(new ExchangeLoginNonceCommand(input.Nonce), http.RequestAborted);
        if (result.IsFailure)
        {
            await SecurityMiddleware.FailAsync(http, result.Error);
            return;
        }
        // SECURITY INVARIANT: INV-SESSION-NONCE
        var session = result.Value;
        if (!security.IsCurrentOperator(session.Actor))
        {
            await runtime.Bus.SendAsync(new LogoutBrowserSessionCommand(session.SessionId), CancellationToken.None);
            await SecurityMiddleware.FailAsync(http, new UnauthorizedError("Operator access required."));
            return;
        }
        http.Response.Cookies.Append(SecurityMiddleware.CookieName, session.SessionId, SessionCookie);
        await JsonAsync(http, IdentityResponse.From(new Caller(session.Actor, session)));
    }

    private async Task LogoutAsync(HttpContext http)
    {
        if (http.Features.GetRequiredFeature<Caller>().Session is not { } session)
        {
            await SecurityMiddleware.FailAsync(http, new ProtocolViolationError("Browser session required."));
            return;
        }
        var result = await runtime.Bus.SendAsync(new LogoutBrowserSessionCommand(session.SessionId), http.RequestAborted);
        if (result.IsFailure)
        {
            await SecurityMiddleware.FailAsync(http, result.Error);
            return;
        }
        // Wake idle subscribers so they reauthenticate immediately without broadcasting any session identifier.
        runtime.Events.Publish(new DaemonStreamEvent("platform.access.changed", Observe, clock.GetUtcNow(), "Access changed."));
        http.Response.Cookies.Delete(SecurityMiddleware.CookieName, SessionCookie);
        http.Response.StatusCode = StatusCodes.Status204NoContent;
    }
}
