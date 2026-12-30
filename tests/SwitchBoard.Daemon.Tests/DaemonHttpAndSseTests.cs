using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Transport;
using static System.Net.Http.HttpMethod;
using static System.Net.HttpStatusCode;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class DaemonHttpAndSseTests
{
    private const string Auth = "/v1/platform/auth";
    private const string Tokens = "/v1/platform/tokens";
    private const string Events = "/v1/events/stream";

    [Fact]
    public async Task AnonymousHealthIsMinimalAndLockedDown()
    {
        await using var app = await DaemonSandbox.StartAsync();
        using var response = await app.SendAsync(Get, "/health");
        Assert.Equal(OK, response.StatusCode);
        Assert.Equal("""{"status":"ok"}""", await response.Content.ReadAsStringAsync());
        string Header(string name) => Assert.Single(response.Headers.GetValues(name));
        Assert.Equal("default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'",
            Header("Content-Security-Policy"));
        Assert.Equal("nosniff", Header("X-Content-Type-Options"));
        Assert.Equal("DENY", Header("X-Frame-Options"));
        Assert.Equal("no-referrer", Header("Referrer-Policy"));
        Assert.Equal("no-store", Header("Cache-Control"));
        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        await app.JsonAsync(Get, Auth + "/me", expected: Unauthorized);
    }

    [Fact]
    public async Task ForeignHostsOriginsAndAmbiguousCredentialsAreRejected()
    {
        await using var app = await DaemonSandbox.StartAsync();
        using var foreign = await app.SendAsync(Get, "/health", host: "evil.example");
        Assert.Equal(BadRequest, foreign.StatusCode);
        var admin = await app.IssueAsync(Administer);
        using var origin = await app.SendAsync(Post, "/v1/platform/audit/verify", admin, origin: "https://evil.example");
        Assert.Equal(Forbidden, origin.StatusCode);
        Assert.False(origin.Headers.Contains("Access-Control-Allow-Origin"));
        var mixed = await app.JsonAsync(Get, Auth + "/me", admin, cookie: "__Host-sb_session=invalid", expected: BadRequest);
        Assert.Equal("ProtocolViolation", mixed.GetProperty("code").GetString());
    }

    [Fact]
    public async Task SingleUseControlNonceCreatesASecureCsrfBoundSessionThatLogoutInvalidates()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var nonce = await app.ControlAsync<IssuedLoginNonceDto>(IpcCommandKind.UiIssueLoginNonce);
        var exchange = new { nonce = nonce.Nonce };
        using var login = await app.SendAsync(Post, Auth + "/exchange", body: exchange);
        Assert.Equal(OK, login.StatusCode);
        var parts = Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';', StringSplitOptions.TrimEntries);
        var cookie = parts[0];
        Assert.True(cookie.StartsWith("__Host-sb_session=", StringComparison.Ordinal) && cookie.Length > "__Host-sb_session=".Length);
        foreach (var flag in new[] { "Secure", "HttpOnly", "SameSite=Strict", "Path=/" })
            Assert.Contains(flag, parts.Skip(1), StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(parts.Skip(1), p => p.StartsWith("Domain=", StringComparison.OrdinalIgnoreCase));
        var identity = await login.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("BrowserSession", identity.GetProperty("authKind").GetString());
        Assert.Contains("platform.audit.verify", identity.GetProperty("capabilities").EnumerateArray().Select(c => c.GetString()));
        var csrf = identity.GetProperty("csrfToken").GetString();
        Assert.False(string.IsNullOrEmpty(csrf));
        await app.JsonAsync(Post, Auth + "/exchange", body: exchange, expected: Unauthorized);
        var bearer = await app.IssueAsync(Administer);
        await app.JsonAsync(Get, Auth + "/me", bearer, cookie: cookie, expected: BadRequest);
        await app.JsonAsync(Post, Auth + "/logout", bearer, expected: BadRequest);
        const string verify = "/v1/platform/audit/verify";
        await app.JsonAsync(Post, verify, cookie: cookie, expected: Forbidden);
        await app.JsonAsync(Post, verify, cookie: cookie, csrf: "wrong", expected: Forbidden);
        await app.JsonAsync(Post, verify, cookie: cookie, csrf: csrf);
        await app.JsonAsync(Post, Auth + "/logout", cookie: cookie, expected: Forbidden);
        await app.JsonAsync(Post, Auth + "/logout", cookie: cookie, csrf: csrf, expected: NoContent);
        await app.JsonAsync(Get, Auth + "/me", cookie: cookie, expected: Unauthorized);
    }

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    [InlineData(Administer)]
    public async Task OnlyAdministratorsCanListOrRevokeAndLocalActionsHaveNoHttpRoute(AccessPermission permission)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var caller = await app.IssueAsync(permission);
        var target = await app.IssueAsync(Observe, "revocation-target");
        var me = await app.JsonAsync(Get, Auth + "/me", caller);
        Assert.Equal(permission.ToString(), me.GetProperty("permission").GetString());
        Assert.False(me.TryGetProperty("csrfToken", out _));
        var grants = me.GetProperty("capabilities").EnumerateArray().Select(c => c.GetString()).ToArray();
        Assert.Equal(permission == Administer, grants.Contains("platform.tokens.revoke"));
        Assert.Equal(permission == Administer, grants.Contains("network.config.import"));
        Assert.Equal(permission == Administer, grants.Contains("platform.update.check"));
        Assert.Contains("platform.update.read", grants);
        Assert.Contains("platform.preferences.read", grants);
        Assert.Equal(permission == Administer, grants.Contains("platform.preferences.write"));
        Assert.Equal(permission >= Operate, grants.Contains("machine.posture.scan"));
        await app.JsonAsync(Post, "/v1/machine/posture/scan", caller, expected: permission >= Operate ? OK : Forbidden);
        await app.JsonAsync(Get, "/v1/machine/tampering/sets/LaunchItems/members", caller, expected: permission == Administer ? OK : Forbidden);
        if (permission == Administer)
        {
            foreach (var invalid in new[] { "1", "launchitems", "Unknown" })
            {
                var err = await app.JsonAsync(Get, $"/v1/machine/tampering/sets/{invalid}/members", caller, expected: BadRequest);
                Assert.Equal("InvalidValue", err.GetProperty("code").GetString());
            }
        }
        foreach (var local in new[] { Tokens, "/v1/machine/tampering/approve", "/v1/platform/update/apply" })
            await app.JsonAsync(Post, local, caller, expected: NotFound);
        var allowed = permission == Administer;
        var listing = await app.JsonAsync(Get, Tokens, caller, expected: allowed ? OK : Forbidden);
        if (allowed)
        {
            Assert.Contains(listing.EnumerateArray(), row => row.GetProperty("id").GetGuid() == target.Token.Id);
            Assert.False(listing.GetRawText().Contains(target.PlaintextSecret, StringComparison.Ordinal));
            Assert.All(listing.EnumerateArray(), row => Assert.False(row.TryGetProperty("plaintextSecret", out _)));
        }
        await app.JsonAsync(Get, Auth + "/me", target);
        await app.JsonAsync(Delete, $"{Tokens}/{target.Token.Id:D}", caller, expected: allowed ? OK : Forbidden);
        await app.JsonAsync(Get, Auth + "/me", target, expected: allowed ? Unauthorized : OK);
    }

    [Fact]
    public async Task PreferencesReadWriteValidateAuditAndPublishStreamEvent()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var observe = await app.IssueAsync(Observe);
        var operate = await app.IssueAsync(Operate);
        var admin = await app.IssueAsync(Administer);
        const string path = "/v1/platform/preferences";

        var initial = await app.JsonAsync(Get, path, observe);
        Assert.Equal("Local", initial.GetProperty("timeZone").GetString());
        Assert.Equal(JsonValueKind.Null, initial.GetProperty("updatedAtUtc").ValueKind);
        Assert.True(initial.TryGetProperty("streamWatermark", out _));

        await app.JsonAsync(Put, path, observe, new { timeZone = "Asia/Taipei" }, Forbidden);
        await app.JsonAsync(Put, path, operate, new { timeZone = "Asia/Taipei" }, Forbidden);

        var invalid = await app.JsonAsync(Put, path, admin, new { timeZone = "Mars/Olympus" }, BadRequest);
        Assert.Equal("InvalidValue", invalid.GetProperty("code").GetString());

        var nonce = (await app.Runtime.Bus.SendAsync(
            new IssueLoginNonceCommand(new ActorDto(ActorKind.LocalOperator, "uid:501", Administer)))).Value;
        using var login = await app.SendAsync(Post, Auth + "/exchange", body: new { nonce = nonce.Nonce });
        var cookie = Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';', 2)[0];
        await app.JsonAsync(Put, path, body: new { timeZone = "UTC" }, cookie: cookie, expected: Forbidden);

        using var streamResponse = await app.SendAsync(Get, Events, observe);
        Assert.Equal(OK, streamResponse.StatusCode);
        using var stream = new StreamReader(await streamResponse.Content.ReadAsStreamAsync());
        await FrameAsync(stream, "stream.connected");

        var saved = await app.JsonAsync(Put, path, admin, new { timeZone = "Asia/Taipei" });
        Assert.Equal("Asia/Taipei", saved.GetProperty("timeZone").GetString());
        Assert.Equal(JsonValueKind.String, saved.GetProperty("updatedAtUtc").ValueKind);

        await FrameAsync(stream, "platform.preferences.changed");

        var reread = await app.JsonAsync(Get, path, observe);
        Assert.Equal("Asia/Taipei", reread.GetProperty("timeZone").GetString());

        var audit = await app.JsonAsync(Get, "/v1/platform/audit?afterSequence=0&limit=50", admin);
        Assert.Contains(audit.GetProperty("entries").EnumerateArray(),
            entry => entry.GetProperty("actionKind").GetString() == "PreferencesUpdated"
                && entry.GetProperty("succeeded").GetBoolean()
                && entry.GetProperty("detail").GetString() == "timezone=Asia/Taipei");
    }

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    [InlineData(Administer)]
    public async Task SnapshotsExposeOnlyPermittedDetail(AccessPermission permission)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var caller = permission == Administer ? admin : await app.IssueAsync(permission);
        await app.ConfigureAsync(admin);
        var audit = await app.JsonAsync(Get, "/v1/platform/audit", caller);
        var routes = await app.JsonAsync(Get, "/v1/network/routes", caller);
        var map = await app.JsonAsync(Get, "/v1/network/routing/map", caller);
        var posture = await app.JsonAsync(Get, "/v1/machine/posture", caller);
        foreach (var snapshot in new[] { audit, routes, map, posture })
        {
            var watermark = snapshot.GetProperty("streamWatermark");
            Assert.Equal(app.Runtime.Events.CurrentWatermark.Epoch, watermark.GetProperty("epoch").GetString());
            Assert.True(watermark.GetProperty("sequence").GetInt64() > 0);
        }

        var full = permission == Administer;
        var entries = audit.GetProperty("entries");
        Assert.NotEmpty(entries.EnumerateArray());
        foreach (var row in entries.EnumerateArray())
        {
            foreach (var field in new[] { "actor", "id", "target", "detail", "previousDigestHex", "entryDigestHex" })
                Assert.Equal(full, row.TryGetProperty(field, out _));
            if (!full)
                Assert.Equal(["sequence", "occurredAtUtc", "actionKind", "targetCategory", "succeeded"],
                    row.EnumerateObject().Select(p => p.Name));
        }
        Assert.Equal(full, audit.TryGetProperty("tipDigestHex", out _));
        Assert.Equal(1, routes.GetProperty("routeCount").GetInt32());
        var reading = posture.GetProperty("readings").EnumerateArray().Single(r => r.GetProperty("protection").GetString() == "Administrators");
        Assert.Equal(1, reading.GetProperty("memberCount").GetInt32());
        var work = map.GetProperty("groups")[0];
        var rule = map.GetProperty("rules")[0];
        if (full)
        {
            Assert.Equal("192.0.2.1", routes.GetProperty("routes")[0].GetProperty("gateway").GetString());
            Assert.Equal("Work", work.GetProperty("label").GetString());
            Assert.Equal("git.example.com", rule.GetProperty("matchValue").GetString());
            Assert.Equal("fixture-admin", reading.GetProperty("members")[0].GetString());
        }
        else
        {
            Assert.Equal(JsonValueKind.Null, routes.GetProperty("routes").ValueKind);
            Assert.DoesNotContain("192.0.2.1", routes.GetRawText());
            Assert.Equal("restricted", rule.GetProperty("matcherSummary").GetString());
            Assert.Equal("Work", work.GetProperty("label").GetString());
            foreach (var hidden in new[] { "git.example.com", "tokyo.example.test" })
                Assert.DoesNotContain(hidden, map.GetRawText());
            Assert.Equal(JsonValueKind.Null, reading.GetProperty("members").ValueKind);
            Assert.DoesNotContain("fixture-admin", posture.GetRawText());
        }
    }

    [Fact]
    public async Task DurableOperationCanBeRecoveredByKeyAndRejectsStaleBasesAndConflictingReuse()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        const string config = "/v1/network/config";
        var candidate = app.Candidate();
        using var accepted = await app.SendAsync(Put, config, admin, candidate);
        Assert.Equal(Accepted, accepted.StatusCode);
        var operation = await accepted.Content.ReadFromJsonAsync<JsonElement>();
        var id = operation.GetProperty("operationId").GetGuid();
        Assert.Equal("Pending", operation.GetProperty("outcome").GetString());
        var path = $"{config}/operations/{id:D}";
        Assert.Equal(path, accepted.Headers.Location?.OriginalString);
        var immediateRetry = await app.JsonAsync(Put, config, admin, candidate, Accepted);
        Assert.Equal(id, immediateRetry.GetProperty("operationId").GetGuid());
        var settled = await app.WaitForOperationAsync(id, admin);
        Assert.Equal("Committed", settled.GetProperty("outcome").GetString());
        var retry = await app.JsonAsync(Put, config, admin, candidate, Accepted);
        Assert.Equal(id, retry.GetProperty("operationId").GetGuid());
        Assert.Equal("Committed", retry.GetProperty("outcome").GetString());
        var stale = await app.JsonAsync(Put, config, admin, app.Candidate(key: "stale", revision: 0), Conflict);
        Assert.Equal("Conflict", stale.GetProperty("code").GetString());
        var conflict = await app.JsonAsync(Put, config, admin, app.Candidate(revision: 1, summary: "change"), Conflict);
        Assert.Equal("Conflict", conflict.GetProperty("code").GetString());
        var other = await app.IssueAsync(Administer, "other-admin");
        await app.JsonAsync(Get, config + "/operations/by-key/first", other, expected: NotFound);
        var recovered = await app.JsonAsync(Get, config + "/operations/by-key/first", admin);
        var direct = await app.JsonAsync(Get, path, admin);
        Assert.Equal(id, recovered.GetProperty("operationId").GetGuid());
        Assert.Equal(operation.GetProperty("candidateRevision").GetInt64(), recovered.GetProperty("candidateRevision").GetInt64());
        Assert.Equal("Committed", recovered.GetProperty("outcome").GetString());
        Assert.True(JsonElement.DeepEquals(direct, recovered));
    }

    [Fact]
    public async Task StreamFiltersReplayResyncsOnForeignEpochAndClosesOnRevocation()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var observer = await app.IssueAsync(Observe);
        var hub = app.Runtime.Events;
        var initial = hub.CurrentWatermark;
        string Id(long delta) => $"{initial.Epoch}:{initial.Sequence + delta}";
        void Publish(string kind, AccessPermission permission) =>
            hub.Publish(new(kind, permission, app.Clock.GetUtcNow(), "fixture"));

        using (var response = await app.SendAsync(Get, Events, observer))
        {
            Assert.Equal(OK, response.StatusCode);
            Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
            using var stream = new StreamReader(await response.Content.ReadAsStreamAsync());
            await FrameAsync(stream, "stream.connected", Id(0));
            Publish("network.status.changed", Observe);
            await FrameAsync(stream, "network.status.changed", Id(1));
        }

        Publish("machine.tampering.updated", Administer);
        Publish("machine.posture.updated", Observe);
        using (var response = await app.SendAsync(Get, Events, observer, lastEventId: Id(1)))
        {
            using var stream = new StreamReader(await response.Content.ReadAsStreamAsync());
            await FrameAsync(stream, "stream.connected", Id(3));
            await FrameAsync(stream, "machine.posture.updated", Id(3));
            Publish("network.routing.changed", Observe);
            await FrameAsync(stream, "network.routing.changed", Id(4));
        }

        using var final = await app.SendAsync(Get, Events, observer, lastEventId: "foreign:1");
        using var reader = new StreamReader(await final.Content.ReadAsStreamAsync());
        await FrameAsync(reader, "stream.connected", Id(4));
        await FrameAsync(reader, "resync.required", Id(4));
        await app.JsonAsync(Delete, $"{Tokens}/{observer.Token.Id:D}", admin);
        await FrameAsync(reader, "session.revoked");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        Assert.Null(await reader.ReadLineAsync(timeout.Token));
    }

    [Fact]
    public async Task ControlSocketRejectsEscapedUnpairedSurrogateAndShutsDownCleanly()
    {
        await using var app = await DaemonSandbox.StartAsync();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await socket.ConnectAsync(new UnixDomainSocketEndPoint(app.ControlSocketPath), deadline.Token);
        using var stream = new NetworkStream(socket);

        var body = Encoding.UTF8.GetBytes("{\"\\uD800\":1}");
        var frame = new byte[IpcSocketPolicy.FrameHeaderBytes + body.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)body.Length);
        body.CopyTo(frame.AsSpan(IpcSocketPolicy.FrameHeaderBytes));
        await stream.WriteAsync(frame, deadline.Token);

        var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
        await stream.ReadExactlyAsync(header, deadline.Token);
        var replyLength = IpcFraming.ReadPayloadLength(header, IpcSocketKind.DaemonControl).Value;
        var replyBytes = new byte[replyLength];
        await stream.ReadExactlyAsync(replyBytes, deadline.Token);
        var reply = IpcFraming.DecodeResponsePayload(replyBytes, IpcSocketKind.DaemonControl).Value;
        Assert.False(reply.Ok);
        Assert.Equal(ErrorCode.ProtocolViolation, reply.Error?.Code);
    }

    [Fact]
    public async Task TransitionsEndpointFiltersChangesOnlyValidatesFlagAndRedactsDetail()
    {
        await using var app = await DaemonSandbox.StartAsync();
        const string machine = "TransitionsFilterTestFsm";
        var transitions = new SqliteFsmTransitionStore(new StorageLocation(app.StorePath), app.Clock);
        Assert.True((await transitions.RecordAsync(new(machine, "Healthy", "ProbeSampled", "Healthy",
            app.Clock.GetUtcNow().AddSeconds(-1), true, Detail: "heartbeat detail"))).IsSuccess);
        Assert.True((await transitions.RecordAsync(new(machine, "Probing", "ProbeSampled", "Healthy",
            app.Clock.GetUtcNow(), true, Detail: "state detail"))).IsSuccess);

        var observer = await app.IssueAsync(Observe);
        var op = await app.IssueAsync(Operate);
        var admin = await app.IssueAsync(Administer);

        await app.JsonAsync(Get, $"/v1/platform/transitions?machine={machine}&changesOnly=invalid", admin, expected: BadRequest);

        var all = await app.JsonAsync(Get, $"/v1/platform/transitions?machine={machine}&changesOnly=false", admin);
        Assert.Equal(2, all.EnumerateArray().Count());

        var changedAdmin = await app.JsonAsync(Get, $"/v1/platform/transitions?machine={machine}&changesOnly=true", admin);
        var onlyAdmin = Assert.Single(changedAdmin.EnumerateArray());
        Assert.Equal("state detail", onlyAdmin.GetProperty("detail").GetString());

        foreach (var limited in new[] { observer, op })
        {
            var changedLimited = await app.JsonAsync(Get, $"/v1/platform/transitions?machine={machine}&changesOnly=true", limited);
            var onlyLimited = Assert.Single(changedLimited.EnumerateArray());
            Assert.Equal(JsonValueKind.Null, onlyLimited.GetProperty("detail").ValueKind);
        }
    }

    [Fact]
    public async Task RefusedProxySelectWithLongNonBmpNameStillAuditsAndKeepsChainValid()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var op = await app.IssueAsync(Operate);
        await app.ConfigureAsync(admin);

        var before = (await app.Runtime.Bus.SendAsync(new QueryAuditLogQuery())).Value.TipSequence;
        var longEmojiProxy = "a" + string.Concat(Enumerable.Repeat("😀", 400));
        using var response = await app.SendAsync(Put, "/v1/network/routing/groups/Work/select", op,
            new { proxyName = longEmojiProxy });
        Assert.NotEqual(ServiceUnavailable, response.StatusCode);
        Assert.InRange((int)response.StatusCode, 400, 499);

        var after = (await app.Runtime.Bus.SendAsync(new QueryAuditLogQuery(AfterSequence: before))).Value;
        var refused = Assert.Single(after.Entries);
        Assert.False(refused.Succeeded);
        Assert.Equal(ControlActionKind.ProxySelected, refused.ActionKind);
        Assert.NotNull(refused.Detail);
        Assert.DoesNotContain("😀", refused.Detail, StringComparison.Ordinal);
        Assert.True((await app.Runtime.Bus.SendAsync(new VerifyAuditChainCommand())).Value.ChainValid);
    }

    private static async Task FrameAsync(StreamReader reader, string kind, string? id = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var first = await reader.ReadLineAsync(timeout.Token);
        Assert.NotNull(first);
        Assert.StartsWith("id: ", first);
        if (id is not null) Assert.Equal("id: " + id, first);
        Assert.Equal("event: " + kind, await reader.ReadLineAsync(timeout.Token));
        var data = await reader.ReadLineAsync(timeout.Token);
        Assert.NotNull(data);
        Assert.StartsWith("data: ", data);
        var json = JsonElement.Parse(data[6..]);
        Assert.Equal($"{json.GetProperty("epoch").GetString()}:{json.GetProperty("sequence").GetInt64()}", first[4..]);
        Assert.Equal("", await reader.ReadLineAsync(timeout.Token));
    }
}
