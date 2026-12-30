using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Composition.Updates;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Network.Persistence;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Release;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Transport;
using static System.Net.Http.HttpMethod;
using static System.Net.HttpStatusCode;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class OperationalScenarioIntegrationTests
{
    private const string Config = "/v1/network/config";
    private const string Routing = "/v1/network/routing";
    private const string Engine = "/v1/network/engine";
    private const string Recovery = "/v1/network/recovery";
    private const string Auth = "/v1/platform/auth";
    private const string Audit = "/v1/platform/audit";
    private const string Transitions = "/v1/platform/transitions";
    private const string Events = "/v1/events/stream";
    private const string LeakAudit = "/v1/network/leak-audit";
    private const string Update = "/v1/platform/update";
    private const string Geo = "/v1/network/geodata";
    private const string Tokyo = "fixture-tokyo-original";
    private const string Singapore = "fixture-singapore-original";
    private const string Rotated = "fixture-tokyo-rotated";
    private const string Legacy = $"""
        mode: rule
        tun:
          enable: true
        proxies:
          - name: Tokyo 01
            type: trojan
            server: tokyo.example.test
            port: 443
            password: {Tokyo}
          - name: Singapore 01
            type: trojan
            server: singapore.example.test
            port: 443
            password: {Singapore}
        proxy-groups:
          - name: Work
            type: select
            proxies: [Tokyo 01, Singapore 01]
        rules:
          - DOMAIN,git.example.com,Work
          - DOMAIN-SUFFIX,example.com,Tokyo 01
          - MATCH,DIRECT
        """;

    [Fact]
    public async Task AdministratorImportsRotatesAndRollsBackRoutingAfterOfflineValidationRefusesAnEdit()
    {
        using var disk = new Sandbox();
        await using var app = await disk.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var freshStatus = await app.JsonAsync(Get, "/v1/network/status", admin);
        Assert.Equal(0, freshStatus.GetProperty("activeRevision").GetInt64());
        Assert.Equal("Off", freshStatus.GetProperty("healthPhase").GetString());
        foreach (var action in new[] { "/start", "/reload", "/restart" })
        {
            var refused = await app.JsonAsync(Post, Engine + action, admin, expected: Conflict);
            Assert.Equal("Conflict", refused.GetProperty("code").GetString());
            Assert.Contains("No active configuration", refused.GetProperty("message").GetString(), StringComparison.Ordinal);
        }
        await app.JsonAsync(Get, Routing + "/map", admin, expected: NotFound);
        var snapshot = await ImportAsync(app, admin);
        var changes = Changes(snapshot, Tokyo, Singapore);
        var validation = await app.JsonAsync(Post, Config + "/validate", admin,
            new { canonicalSnapshotJson = snapshot, secretChanges = changes });
        Assert.True(validation.GetProperty("valid").GetBoolean());
        Assert.Empty(validation.GetProperty("errors").EnumerateArray());

        var first = new
        {
            canonicalSnapshotJson = snapshot,
            secretChanges = changes,
            expectedActiveRevision = 0,
            clientRequestKey = "key-rev1",
            summary = "Import work routing",
        };
        var id = await OperationAsync(app, admin, Put, Config, first, first.clientRequestKey, 1, 1, "Committed");
        var original = await app.SecretReferencesAsync();
        var replay = await app.JsonAsync(Put, Config, admin, first, Accepted);
        Assert.Equal(id, replay.GetProperty("operationId").GetGuid());
        await app.JsonAsync(Put, Config, admin, first with { summary = "Different request" }, Conflict);
        await app.JsonAsync(Put, Config, admin, first with { clientRequestKey = "stale" }, Conflict);
        Assert.Single((await app.JsonAsync(Get, Config + "/revisions", admin)).EnumerateArray());

        var map = await app.JsonAsync(Get, Routing + "/map", admin);
        var group = Assert.Single(map.GetProperty("groups").EnumerateArray());
        Assert.Equal("Work", group.GetProperty("label").GetString());
        var rule = map.GetProperty("rules")[0];
        Assert.Equal("git.example.com", rule.GetProperty("matchValue").GetString());
        Assert.Equal(group.GetProperty("id").GetString(), rule.GetProperty("targetRef").GetString());
        const string input = "git.example.com";
        var active = await app.JsonAsync(Post, Routing + "/trace", admin, new { input });
        Assert.Equal("Matched", active.GetProperty("outcome").GetString());
        Assert.Equal("Work", active.GetProperty("evaluatedSteps")[0].GetProperty("target").GetString());
        Assert.Equal(0, active.GetProperty("winningRuleIndex").GetInt32());
        Assert.Equal("Unresolved", active.GetProperty("destinationStatus").GetString());
        var draft = snapshot.Replace(input, "other.example.com", StringComparison.Ordinal);
        var trace = await app.JsonAsync(Post, Routing + "/trace", admin, new { input, draftCanonicalSnapshotJson = draft });
        Assert.Equal("Matched", trace.GetProperty("outcome").GetString());
        Assert.Equal("Tokyo 01", trace.GetProperty("resolvedDestination").GetString());
        Assert.Equal(1, trace.GetProperty("winningRuleIndex").GetInt32());

        var rotation = first with
        {
            secretChanges = Changes(snapshot, Rotated, null),
            expectedActiveRevision = 1,
            clientRequestKey = "key-rev2",
            summary = "Rotate Tokyo only",
        };
        await OperationAsync(app, admin, Put, Config, rotation, rotation.clientRequestKey, 2, 2, "Committed");
        var rotated = await app.SecretReferencesAsync();
        Assert.NotEqual(original.TokyoId, rotated.TokyoId);
        Assert.Equal(original.SingaporeId, rotated.SingaporeId);

        var gate = app.Services.HoldValidation = new ValidationGate();
        var edit = rotation with
        {
            canonicalSnapshotJson = draft,
            secretChanges = Changes(snapshot, null, null),
            expectedActiveRevision = 2,
            clientRequestKey = "key-rev3",
            summary = "Change work domain",
        };
        var accepted = await app.JsonAsync(Put, Config, admin, edit, Accepted);
        var pendingId = accepted.GetProperty("operationId").GetGuid();
        Assert.Equal("Pending", accepted.GetProperty("outcome").GetString());
        Assert.Equal(3, accepted.GetProperty("candidateRevision").GetInt64());
        Assert.Equal(2, accepted.GetProperty("activeRevision").GetInt64());
        try
        {
            await gate.Entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            var pendingById = await app.JsonAsync(Get, $"{Config}/operations/{pendingId:D}", admin);
            var pending = await app.JsonAsync(Get, Config + "/operations/by-key/" + edit.clientRequestKey, admin);
            Assert.Equal(pendingId, pendingById.GetProperty("operationId").GetGuid());
            Assert.Equal(pendingId, pending.GetProperty("operationId").GetGuid());
            Assert.Equal("Validating", pendingById.GetProperty("phase").GetString());
            Assert.Equal("Validating", pending.GetProperty("phase").GetString());
            Assert.Equal("Pending", pending.GetProperty("outcome").GetString());
            Assert.Equal(3, pending.GetProperty("candidateRevision").GetInt64());
            Assert.Equal(2, pending.GetProperty("committedRevision").GetInt64());
            Assert.Equal(3, (await app.LocalStatusAsync()).GetProperty("inFlightRevision").GetInt64());

            var concurrent = await app.JsonAsync(Put, Config, admin, edit with { clientRequestKey = "key-rev3-concurrent" }, Conflict);
            Assert.Equal("Conflict", concurrent.GetProperty("code").GetString());
        }
        finally
        {
            gate.Reject.SetResult();
            app.Services.HoldValidation = null;
        }
        var operation = await WaitForOperationAsync(app, admin, pendingId);
        Assert.Equal("Rejected", operation.GetProperty("outcome").GetString());
        var root = await app.LocalStatusAsync();
        Assert.Equal("Rejected", root.GetProperty("lastOutcome").GetProperty("lastOutcome").GetString());
        Assert.Equal(3, root.GetProperty("lastOutcome").GetProperty("inFlightRevision").GetInt64());
        Assert.Equal(JsonValueKind.Null, root.GetProperty("inFlightRevision").ValueKind);
        Assert.Equal(2, root.GetProperty("activeRevision").GetInt64());
        Assert.Equal(2, operation.GetProperty("committedRevision").GetInt64());
        Assert.Equal(2, operation.GetProperty("effectiveRevision").GetInt64());
        Assert.False(operation.GetProperty("liveEvidenceReady").GetBoolean());
        Assert.Equal(2, (await app.JsonAsync(Get, Config, admin)).GetProperty("activeRevision").GetInt64());
        Assert.Equal(rotated, await app.SecretReferencesAsync());

        var rollback = new { targetRevision = 1, expectedActiveRevision = 2, clientRequestKey = "restore-rev1" };
        await OperationAsync(app, admin, Post, Config + "/rollback", rollback, rollback.clientRequestKey, 1, 1, "RolledBack");
        Assert.Equal(original, await app.SecretReferencesAsync());
        var audit = await app.JsonAsync(Get, Audit, admin);
        Assert.Contains(audit.GetProperty("entries").EnumerateArray(), e =>
            e.GetProperty("actionKind").GetString() == "ConfigurationRolledBack" && e.GetProperty("succeeded").GetBoolean());
        await VerifyAuditAsync(app, admin);
    }

    [Fact]
    public async Task OperatorRestartsAndSelectsAnExitWhileOnlyAnAdministratorCanChangeRecovery()
    {
        using var disk = new Sandbox();
        await using var app = await disk.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var op = await app.IssueAsync(Operate);
        var observer = await app.IssueAsync(Observe);
        await ConfigureAsync(app, admin);

        async Task<long> PhaseAsync(string expected)
        {
            var status = await app.JsonAsync(Get, "/v1/network/status", op);
            Assert.Equal(expected, status.GetProperty("enginePhase").GetString());
            Assert.Equal(1, status.GetProperty("activeRevision").GetInt64());
            return status.GetProperty("engineGeneration").GetInt64();
        }

        // A verified apply already starts the engine. Starting again must conflict.
        await PhaseAsync("Running");
        await app.JsonAsync(Post, Engine + "/start", op, expected: Conflict);
        await app.JsonAsync(Post, Engine + "/stop", op);
        await PhaseAsync("Stopped");
        await app.JsonAsync(Post, Engine + "/start", op);
        var generation = await PhaseAsync("Running");
        await app.JsonAsync(Post, Engine + "/reload", op);
        Assert.Equal(generation, await PhaseAsync("Running"));
        Assert.Equal(1, app.Services.Reloads);
        await app.JsonAsync(Post, Engine + "/restart", op);
        Assert.True(await PhaseAsync("Running") > generation);

        var selection = await app.JsonAsync(Put, Routing + "/groups/Work/select", op, new { proxyName = "Tokyo 01" });
        Assert.Equal("Observed", selection.GetProperty("selectionSource").GetString());
        Assert.True(app.Services.Engine.ReadBackAfterSelect);
        var groups = await app.JsonAsync(Get, Routing + "/groups", op);
        Assert.Equal("Tokyo 01", Assert.Single(groups.EnumerateArray()).GetProperty("selectedProxy").GetString());
        var map = await app.JsonAsync(Get, Routing + "/map", admin);
        var work = Assert.Single(map.GetProperty("groups").EnumerateArray());
        Assert.Equal("Observed", work.GetProperty("selectionSource").GetString());
        var selected = work.GetProperty("selectedRef").GetString();
        Assert.Contains(map.GetProperty("destinations").EnumerateArray(), d =>
            d.GetProperty("id").GetString() == selected && d.GetProperty("label").GetString() == "Tokyo 01");

        await app.JsonAsync(Put, Recovery + "/mode", op, new { mode = "Auto" }, Forbidden);
        Assert.Equal("Off", (await app.JsonAsync(Get, Recovery, op)).GetProperty("mode").GetString());
        foreach (var mode in new[] { "Watch", "Auto" })
        {
            await app.JsonAsync(Put, Recovery + "/mode", admin, new { mode });
            Assert.Equal(mode, (await app.JsonAsync(Get, Recovery, op)).GetProperty("mode").GetString());
        }
        await app.JsonAsync(Post, Recovery + "/reset-circuit", op, expected: Forbidden);
        await app.JsonAsync(Post, Recovery + "/reset-circuit", admin, expected: Conflict);
        var restores = app.Services.Engine.Restores;
        await app.JsonAsync(Post, "/v1/network/guard/unseal", observer, expected: Forbidden);
        Assert.Equal(restores, app.Services.Engine.Restores);
        await app.JsonAsync(Post, "/v1/network/guard/unseal", op);
        Assert.Equal(restores + 1, app.Services.Engine.Restores);
        await app.JsonAsync(Post, Engine + "/stop", op);
        await PhaseAsync("Stopped");

        // Rehydrate a tripped policy, without waiting for or performing automatic recovery actions.
        await app.StopAsync();
        var policies = new SqliteRecoveryPolicyRepository(disk.Store);
        var policy = (await policies.LoadAsync()).Value!;
        Assert.True(policy.TripCircuit(disk.Clock).IsSuccess);
        Assert.True((await policies.SaveAsync(policy)).IsSuccess);
        await using var restarted = await disk.StartAsync();
        Assert.True((await restarted.JsonAsync(Get, Recovery, op)).GetProperty("circuitTripped").GetBoolean());
        var reset = await restarted.JsonAsync(Post, Recovery + "/reset-circuit", admin);
        Assert.False(reset.GetProperty("circuitTripped").GetBoolean());
        Assert.Equal("Auto", reset.GetProperty("mode").GetString());

        // Root owns the engine and revision FSMs. The daemon persists their monitoring boundaries.
        var transitions = await restarted.JsonAsync(Get, Transitions, admin);
        void AcceptedEvent(string machine, string name) =>
            Assert.Contains(transitions.EnumerateArray(), row => row.GetProperty("accepted").GetBoolean()
                && row.GetProperty("machineName").GetString() == machine && row.GetProperty("eventName").GetString() == name);
        AcceptedEvent("NetworkHealthFsm", "PlannedOperationStarted");
        AcceptedEvent("NetworkHealthFsm", "PlannedOperationEnded");
        AcceptedEvent("RecoveryFsm", "ConfigMutationLockChanged");
        AcceptedEvent("RecoveryFsm", "RecoveryModeChanged");
        AcceptedEvent("RecoveryFsm", "RecoveryCircuitResetRequested");
        var audit = await restarted.JsonAsync(Get, Audit, admin);
        foreach (var action in new[] { "ConfigurationApplied", "EngineStarted", "EngineReloaded", "EngineRestarted", "EngineStopped" })
            Assert.Contains(audit.GetProperty("entries").EnumerateArray(), row =>
                row.GetProperty("actionKind").GetString() == action && row.GetProperty("succeeded").GetBoolean());
    }

    [Fact]
    public async Task BrowserAndTokenHoldersSeeOnlyAuthorizedDetailsAndEventsUntilTheirAccessEnds()
    {
        using var disk = new Sandbox();
        await using var app = await disk.StartAsync();
        var observer = await app.IssueAsync(Observe);
        var op = await app.IssueAsync(Operate);
        var admin = await app.IssueAsync(Administer);
        await ConfigureAsync(app, admin);
        // Supply a nonempty diagnostic so the restricted projection cannot pass vacuously.
        var store = new SqliteFsmTransitionStore(disk.Store, disk.Clock);
        Assert.True((await store.RecordAsync(new("RecoveryFsm", "Armed", "RecoveryActionFailed", "Watching",
            disk.Clock.GetUtcNow(), false, Detail: "private diagnostic"))).IsSuccess);
        foreach (var token in new[] { observer, op, admin })
        {
            var full = token == admin;
            var audit = await app.JsonAsync(Get, Audit, token);
            Assert.Equal(full, audit.TryGetProperty("tipDigestHex", out _));
            Assert.NotEmpty(audit.GetProperty("entries").EnumerateArray());
            Assert.All(audit.GetProperty("entries").EnumerateArray(), e =>
            {
                foreach (var field in new[] { "actor", "target", "detail", "entryDigestHex" })
                    Assert.Equal(full, e.TryGetProperty(field, out _));
            });
            var routes = await app.JsonAsync(Get, "/v1/network/routes", token);
            Assert.Equal(full, routes.GetRawText().Contains("192.0.2.1", StringComparison.Ordinal));
            var config = await app.JsonAsync(Get, Config, token);
            Assert.Equal(full, config.GetProperty("canonicalSnapshotJson").GetString() is not null);
            var leak = await app.JsonAsync(Post, LeakAudit, token);
            var finding = leak.GetProperty("findings").EnumerateArray()
                .Single(f => f.GetProperty("code").GetString() == "TunnelRouteOnPrimary");
            Assert.Equal(full ? "1 route(s) on en7." : null, finding.GetProperty("detail").GetString());
            var transitions = await app.JsonAsync(Get, Transitions, token);
            var diagnostic = transitions.EnumerateArray().Single(t => t.GetProperty("eventName").GetString() == "RecoveryActionFailed");
            Assert.Equal(full ? "private diagnostic" : null, diagnostic.GetProperty("detail").GetString());
            var map = await app.JsonAsync(Get, Routing + "/map", token);
            // ADR-016 Decision 1C: group and exit labels are visible to Observe/Operate consistently with
            // /v1/network/routing/groups, while rule matchers and exit server hosts remain Administer-only.
            foreach (var visibleLabel in new[] { "Work", "Tokyo 01" })
                Assert.Contains(visibleLabel, map.GetRawText(), StringComparison.Ordinal);
            foreach (var detail in new[] { "git.example.com", "tokyo.example.test" })
                Assert.Equal(full, map.GetRawText().Contains(detail, StringComparison.Ordinal));
        }

        var nonce = await app.ControlAsync<IssuedLoginNonceDto>(IpcCommandKind.UiIssueLoginNonce);
        using var login = await app.SendAsync(Post, Auth + "/exchange", body: new { nonce = nonce.Nonce });
        Assert.Equal(OK, login.StatusCode);
        var cookie = Assert.Single(login.Headers.GetValues("Set-Cookie")).Split(';')[0];
        Assert.True(cookie.StartsWith("__Host-sb_session=", StringComparison.Ordinal) && cookie.Length > "__Host-sb_session=".Length);
        var csrf = (await login.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("csrfToken").GetString();
        Assert.False(string.IsNullOrEmpty(csrf));
        await app.JsonAsync(Get, Auth + "/me", admin, cookie: cookie, expected: BadRequest);
        await app.JsonAsync(Post, LeakAudit, cookie: cookie, expected: Forbidden);
        await app.JsonAsync(Post, Auth + "/logout", cookie: cookie, expected: Forbidden);
        await app.JsonAsync(Post, LeakAudit, cookie: cookie, csrf: csrf);

        var hub = app.Runtime.Events;
        string Cursor() => $"{hub.CurrentWatermark.Epoch}:{hub.CurrentWatermark.Sequence}";
        void Publish(string kind, AccessPermission permission) =>
            hub.Publish(new(kind, permission, disk.Clock.GetUtcNow(), "fixture"));
        var start = Cursor();
        string last;
        using (var limited = await app.StreamAsync(observer))
        using (var full = await app.StreamAsync(admin))
        {
            await FrameAsync(limited, "stream.connected", start);
            await FrameAsync(full, "stream.connected", start);
            Publish("machine.tampering.updated", Administer);
            await FrameAsync(full, "machine.tampering.updated", Cursor());
            Publish("network.status.changed", Observe);
            last = Cursor();
            await FrameAsync(limited, "network.status.changed", last);
            await FrameAsync(full, "network.status.changed", last);
        }

        Publish("machine.tampering.updated", Administer);
        Publish("network.routing.changed", Observe);
        using (var replay = await app.StreamAsync(observer, last))
        {
            await FrameAsync(replay, "stream.connected", Cursor());
            await FrameAsync(replay, "network.routing.changed", Cursor());
            Publish("network.status.changed", Observe);
            await FrameAsync(replay, "network.status.changed", Cursor());
        }
        for (var i = 0; i < 257; i++) Publish("network.status.changed", Observe);
        using (var stale = await app.StreamAsync(observer, last))
        {
            await FrameAsync(stale, "stream.connected", Cursor());
            var resync = await FrameAsync(stale, "resync.required", Cursor());
            Assert.Equal("cursor_expired_or_epoch_changed", resync.GetProperty("reason").GetString());
            await app.JsonAsync(Delete, $"/v1/platform/tokens/{observer.Token.Id:D}", admin);
            await RevokedAsync(stale);
        }
        using var browser = await app.StreamAsync(cookie: cookie);
        await FrameAsync(browser, "stream.connected", Cursor());
        await app.JsonAsync(Post, Auth + "/logout", cookie: cookie, csrf: csrf, expected: NoContent);
        await RevokedAsync(browser);
        await app.JsonAsync(Get, Auth + "/me", cookie: cookie, expected: Unauthorized);
    }

    [Fact]
    public async Task AdministratorDiscoversOnlyFreshAuthenticUpdatesFromThePinnedRepository()
    {
        using var disk = new Sandbox();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var pin = ReleaseSigningPublicKey.Create("fixture", key.ExportSubjectPublicKeyInfo()).Value;
        using var feed = new Feed();
        Directory.CreateDirectory(disk.Layout.StateDir);
        var policy = new UpdatePolicyDocument(1, ReleaseChannel.Stable, UpdateMode.NotifyOnly, disk.Clock.GetUtcNow(), Feed.Url);
        File.WriteAllText(disk.Layout.UpdatePolicyPath, JsonSerializer.Serialize(policy, ReleaseJsonContext.Default.UpdatePolicyDocument));
        File.WriteAllText(disk.Layout.ReleaseStatePath,
            """{"schemaVersion":1,"current":{"version":"1.0.0"},"lastManifestSequence":3}""");
        using var client = SignedReleaseFeedClient.CreateForTesting(disk.Layout.StateDir, disk.Clock,
            ReleaseTrustRing.Create(pin).Value, feed, PinnedReleaseTrust.DefaultDownloadUrlPrefix);
        await using var app = await disk.StartAsync(client);
        var admin = await app.IssueAsync(Administer);
        var op = await app.IssueAsync(Operate);
        var local = await app.JsonAsync(Get, Update + "/status", op);
        Assert.Equal("NotifyOnly", local.GetProperty("mode").GetString());
        Assert.Equal("1.0.0", local.GetProperty("currentVersion").GetString());
        Assert.Equal(JsonValueKind.Null, local.GetProperty("lastCheckedAtUtc").ValueKind);
        await app.JsonAsync(Post, Update + "/check", op, expected: Forbidden);
        Assert.Empty(feed.Requests);

        var now = disk.Clock.GetUtcNow();
        feed.Sign(key, now, 5);
        var offer = await app.JsonAsync(Post, Update + "/check", admin);
        Assert.Equal([Feed.Url + "/channels/stable.json", Feed.Url + "/channels/stable.sig"], feed.Requests);
        Assert.True(offer.GetProperty("signatureVerified").GetBoolean());
        Assert.True(offer.GetProperty("updateEligible").GetBoolean());
        Assert.Equal(5, offer.GetProperty("manifestSequence").GetInt64());
        Assert.Equal("1.1.0", offer.GetProperty("availableVersion").GetString());
        Assert.Equal("Fix routing today", offer.GetProperty("releaseNotesSummary").GetString());

        async Task RefusedAsync()
        {
            var previous = feed.Requests.Count;
            var error = await app.JsonAsync(Post, Update + "/check", admin, expected: Forbidden);
            Assert.Equal("SecurityViolation", error.GetProperty("code").GetString());
            Assert.Equal(previous + 2, feed.Requests.Count);
            var status = await app.JsonAsync(Get, Update + "/status", admin);
            Assert.False(status.GetProperty("signatureVerified").GetBoolean());
            Assert.False(status.GetProperty("updateEligible").GetBoolean());
            foreach (var field in new[] { "availableVersion", "manifestSequence", "releaseNotesSummary" })
                Assert.Equal(JsonValueKind.Null, status.GetProperty(field).ValueKind);
        }

        feed.Sign(key, now, 4);
        await RefusedAsync();
        feed.Sign(key, now, 6, expired: true);
        await RefusedAsync();
        feed.Sign(key, now, 6);
        feed.Signature[0] ^= 1;
        await RefusedAsync();
        feed.Sign(key, now, 6, prefix: "https://github.com/other/SwitchBoard-releases/releases/download/");
        await RefusedAsync();
        await app.JsonAsync(Post, Update + "/apply", admin, expected: NotFound);
    }

    [Fact]
    public async Task GeoSiteRuleValidatesOnlyAfterTheExactAssetIsInstalledAndReadBack()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var input = new { canonicalSnapshotJson = app.Snapshot(second: Network.Contracts.Configuration.RuleKind.GeoSite) };
        var failed = await app.JsonAsync(Post, Config + "/validate", admin, input);
        Assert.False(failed.GetProperty("valid").GetBoolean());
        Assert.Contains("Required geodata assets are missing: GeoSite.", failed.GetProperty("errors").EnumerateArray()
            .Select(error => error.GetString()));
        var data = new byte[] { 0x0A, 0x04, 0x0A, 0x02, (byte)'C', (byte)'N' };
        var digest = Convert.ToHexStringLower(SHA256.HashData(data));
        // M4: importing files inside SwitchBoard's own installation tree must fail closed.
        var insideTree = Path.Combine(Path.GetDirectoryName(app.StorePath)!, "fixture.dat");
        await File.WriteAllBytesAsync(insideTree, data);
        var insideRefused = await app.JsonAsync(Post, Geo + "/import", admin,
            new { kind = "GeoSite", localSourcePath = insideTree, expectedSha256Hex = digest }, Forbidden);
        Assert.Equal("SecurityViolation", insideRefused.GetProperty("code").GetString());

        var externalDir = Directory.CreateTempSubdirectory("sb-geodata-ext-");
        try
        {
            // H-04: corrupt geodata with matching SHA-256 must fail structural verification before promotion.
            var corruptData = "synthetic geosite asset"u8.ToArray();
            var corruptPath = Path.Combine(externalDir.FullName, "corrupt.dat");
            await File.WriteAllBytesAsync(corruptPath, corruptData);
            var corruptRefused = await app.JsonAsync(Post, Geo + "/import", admin,
                new { kind = "GeoSite", localSourcePath = corruptPath, expectedSha256Hex = Convert.ToHexStringLower(SHA256.HashData(corruptData)) }, Forbidden);
            Assert.Equal("SecurityViolation", corruptRefused.GetProperty("code").GetString());

            var source = Path.Combine(externalDir.FullName, "fixture.dat");
            await File.WriteAllBytesAsync(source, data);
            var import = new { kind = "GeoSite", localSourcePath = source, expectedSha256Hex = digest };
            var refused = await app.JsonAsync(Post, Geo + "/import", admin, import with { expectedSha256Hex = new string('0', 64) }, Forbidden);
            Assert.Equal("SecurityViolation", refused.GetProperty("code").GetString());
            Assert.Empty((await app.JsonAsync(Get, Geo, admin)).GetProperty("installed").EnumerateArray());
            var promoted = await app.JsonAsync(Post, Geo + "/import", admin, import);
            var asset = Assert.Single((await app.JsonAsync(Get, Geo, admin)).GetProperty("installed").EnumerateArray());
            Assert.True(JsonElement.DeepEquals(promoted, asset));
            Assert.Equal("Geodata", asset.GetProperty("assetKind").GetString());
            Assert.Equal("GeoSite", asset.GetProperty("name").GetString());
            Assert.Equal(digest, asset.GetProperty("sha256Hex").GetString());
            Assert.Equal(data.Length, asset.GetProperty("sizeBytes").GetInt64());
            var installed = Path.Combine(Path.GetDirectoryName(app.StorePath)!, "../engine/geodata/geosite.dat");
            Assert.Equal(data, await File.ReadAllBytesAsync(installed));
            var valid = await app.JsonAsync(Post, Config + "/validate", admin, input);
            Assert.True(valid.GetProperty("valid").GetBoolean());
            Assert.Empty(valid.GetProperty("errors").EnumerateArray());
        }
        finally
        {
            externalDir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task RestartingDaemonAndRootPreservesRoutingAccessRevocationAndTheAuditTip()
    {
        using var disk = new Sandbox();
        IssuedAccessTokenDto admin;
        IssuedAccessTokenDto revoked;
        string tip;
        long count;
        await using (var first = await disk.StartAsync())
        {
            admin = await first.IssueAsync(Administer);
            await ConfigureAsync(first, admin);
            revoked = await first.IssueAsync(Observe);
            await first.JsonAsync(Get, Auth + "/me", revoked);
            await first.JsonAsync(Delete, $"/v1/platform/tokens/{revoked.Token.Id:D}", admin);
            var before = await VerifyAuditAsync(first, admin);
            tip = before.GetProperty("tipDigestHex").GetString()!;
            count = before.GetProperty("verifiedEntryCount").GetInt64();
        }

        Assert.True(File.Exists(disk.Store.StoreFilePath));
        Assert.True(File.Exists(disk.Layout.AuditTipPath));
        await using var second = await disk.StartAsync();
        await second.JsonAsync(Get, Auth + "/me", revoked, expected: Unauthorized);
        var identity = await second.JsonAsync(Get, Auth + "/me", admin);
        Assert.Equal("Administer", identity.GetProperty("permission").GetString());
        var config = await second.JsonAsync(Get, Config, admin);
        Assert.Equal(1, config.GetProperty("activeRevision").GetInt64());
        Assert.Contains("git.example.com", config.GetProperty("canonicalSnapshotJson").GetString());
        var after = await VerifyAuditAsync(second, admin);
        Assert.Equal(tip, after.GetProperty("tipDigestHex").GetString());
        Assert.Equal(count, after.GetProperty("verifiedEntryCount").GetInt64());
    }

    private static async Task<string> ImportAsync(Session app, IssuedAccessTokenDto admin)
    {
        var preview = await app.JsonAsync(Post, Config + "/import", admin, new { rawEngineConfigPayload = Legacy });
        Assert.True(preview.GetProperty("valid").GetBoolean());
        Assert.Equal(2, preview.GetProperty("extractedSecretCount").GetInt32());
        var snapshot = preview.GetProperty("canonicalSnapshotJson").GetString()!;
        var exits = JsonElement.Parse(snapshot).GetProperty("exits");
        Assert.Equal(2, exits.GetArrayLength());
        Assert.All(exits.EnumerateArray(), e => Assert.True(e.GetProperty("hasSecret").GetBoolean()));
        return snapshot;
    }

    private static object[] Changes(string snapshot, string? tokyo, string? singapore) =>
        JsonElement.Parse(snapshot).GetProperty("exits").EnumerateArray().Select(exit =>
        {
            var password = exit.GetProperty("name").GetString() switch
            {
                "Tokyo 01" => tokyo,
                "Singapore 01" => singapore,
                _ => throw new InvalidDataException(),
            };
            return new
            {
                ownerKind = "Exit",
                ownerId = exit.GetProperty("id").GetGuid(),
                action = password is null ? "Keep" : "Replace",
                payloadJson = password is null ? null : JsonSerializer.Serialize(new { schemaVersion = 1, password }),
            };
        }).ToArray();

    private static async Task ConfigureAsync(Session app, IssuedAccessTokenDto admin)
    {
        var snapshot = await ImportAsync(app, admin);
        var request = new
        {
            canonicalSnapshotJson = snapshot,
            secretChanges = Changes(snapshot, Tokyo, Singapore),
            expectedActiveRevision = 0,
            clientRequestKey = "initial",
            summary = "Set up work routing",
        };
        await OperationAsync(app, admin, Put, Config, request, request.clientRequestKey, 1, 1, "Committed");
    }

    private static async Task<Guid> OperationAsync(Session app, IssuedAccessTokenDto admin, HttpMethod method,
        string path, object body, string key, long candidate, long active, string outcome)
    {
        using var response = await app.SendAsync(method, path, admin, body);
        Assert.Equal(Accepted, response.StatusCode);
        var receipt = await ReadJsonAsync(response);
        var id = receipt.GetProperty("operationId").GetGuid();
        var location = $"{Config}/operations/{id:D}";
        Assert.Equal(location, response.Headers.Location?.OriginalString);
        Assert.Equal(candidate, receipt.GetProperty("candidateRevision").GetInt64());
        Assert.Equal("Pending", receipt.GetProperty("outcome").GetString());
        _ = await WaitForOperationAsync(app, admin, id);
        // Re-read after settlement so both snapshots capture the same post-Publish streamWatermark.
        var operation = await app.JsonAsync(Get, location, admin);
        var byKey = await app.JsonAsync(Get, Config + "/operations/by-key/" + key, admin);
        Assert.True(JsonElement.DeepEquals(operation, byKey));
        Assert.Equal(id, operation.GetProperty("operationId").GetGuid());
        Assert.Equal(candidate, operation.GetProperty("candidateRevision").GetInt64());
        Assert.Equal(active, operation.GetProperty("committedRevision").GetInt64());
        Assert.Equal(active, operation.GetProperty("effectiveRevision").GetInt64());
        Assert.Equal(outcome, operation.GetProperty("outcome").GetString());
        Assert.Equal(active, (await app.JsonAsync(Get, Config, admin)).GetProperty("activeRevision").GetInt64());
        return id;
    }

    private static async Task<JsonElement> WaitForOperationAsync(Session app, IssuedAccessTokenDto admin, Guid id)
    {
        var elapsed = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            var current = await app.JsonAsync(Get, $"{Config}/operations/{id:D}", admin);
            if (current.GetProperty("outcome").GetString() != "Pending")
            {
                return current;
            }

            if (elapsed.Elapsed >= TimeSpan.FromSeconds(10))
            {
                Assert.Fail($"Operation {id:D} remained Pending: {current.GetRawText()}");
            }

            await Task.Delay(25);
        }
    }

    private static async Task<JsonElement> VerifyAuditAsync(Session app, IssuedAccessTokenDto admin)
    {
        var verification = await app.JsonAsync(Post, Audit + "/verify", admin);
        foreach (var flag in new[] { "chainValid", "anchorAvailable", "anchorMatched" })
            Assert.True(verification.GetProperty(flag).GetBoolean());
        var status = await app.LocalStatusAsync();
        var anchor = status.GetProperty("auditTip");
        Assert.Equal(1, status.GetProperty("activeRevision").GetInt64());
        Assert.Equal(anchor.GetProperty("sequence").GetInt64(), verification.GetProperty("verifiedEntryCount").GetInt64());
        Assert.Equal(anchor.GetProperty("tipSha256Hex").GetString(), verification.GetProperty("tipDigestHex").GetString());
        return verification;
    }

    private static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response)
    {
        var json = await response.Content.ReadAsStringAsync();
        foreach (var hidden in new[] { Tokyo, Singapore, Rotated, "secretId" })
            Assert.False(json.Contains(hidden, StringComparison.Ordinal));
        return JsonElement.Parse(json);
    }

    private static async Task<JsonElement> FrameAsync(StreamReader stream, string kind, string? cursor = null)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var id = await stream.ReadLineAsync(timeout.Token);
        if (cursor is not null) Assert.Equal("id: " + cursor, id);
        Assert.Equal("event: " + kind, await stream.ReadLineAsync(timeout.Token));
        var line = await stream.ReadLineAsync(timeout.Token);
        Assert.NotNull(line);
        Assert.StartsWith("data: ", line);
        var data = JsonElement.Parse(line[6..]);
        Assert.Equal($"id: {data.GetProperty("epoch").GetString()}:{data.GetProperty("sequence").GetInt64()}", id);
        Assert.Equal("", await stream.ReadLineAsync(timeout.Token));
        return data;
    }

    private static async Task RevokedAsync(StreamReader stream)
    {
        await FrameAsync(stream, "session.revoked");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        Assert.Null(await stream.ReadLineAsync(timeout.Token));
    }

    private sealed class Feed : HttpMessageHandler
    {
        public const string Url = "https://updates.example.test";
        public List<string> Requests { get; } = [];
        private byte[] _manifest = [];
        public byte[] Signature { get; private set; } = [];

        public void Sign(ECDsa key, DateTimeOffset now, long sequence, bool expired = false,
            string prefix = "https://github.com/alvstw/SwitchBoard-releases/releases/download/")
        {
            const string zip = "switchboard-1.1.0-osx-arm64.zip";
            var sha = new string('a', 64);
            var bundle = new BundleArtifactRecord("osx-arm64", sha, sha, sha, sha, "1.2.3", sha, sha, 512);
            var artifact = new ChannelArtifactRecord(zip, 1234, sha, $"{prefix}v1.1.0/{zip}", bundle);
            var manifest = new ChannelManifestDocument(2, "1.1.0", ReleaseChannel.Stable, "0.9.0",
                now.AddDays(-1), sequence, expired ? now.AddMinutes(-1) : now.AddDays(1), [artifact], "Fix\nrouting\u202etoday");
            _manifest = JsonSerializer.SerializeToUtf8Bytes(manifest, ReleaseJsonContext.Default.ChannelManifestDocument);
            Signature = key.SignData(_manifest, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(Get, request.Method);
            var url = request.RequestUri!.AbsoluteUri;
            Requests.Add(url);
            var bytes = url switch
            {
                Url + "/channels/stable.json" => _manifest,
                Url + "/channels/stable.sig" => JsonSerializer.SerializeToUtf8Bytes(
                    new ReleaseSignatureDocument(1, "ECDSA-P384-SHA384", "fixture", Convert.ToBase64String(Signature)),
                    ReleaseJsonContext.Default.ReleaseSignatureDocument),
                _ => throw new InvalidOperationException("Unexpected feed request."),
            };
            return Task.FromResult(new HttpResponseMessage(OK) { Content = new ByteArrayContent(bytes) });
        }
    }

    // The disk outlives both servers. Each start creates new services, credentials and listeners.
    private sealed class Sandbox : IDisposable
    {
        public RootLayout Layout { get; } = new("/private/tmp/sbo-" + Guid.NewGuid().ToString("N")[..14]);
        public TestClock Clock { get; } = new();
        public StorageLocation Store => new(Path.Combine(Layout.BaseDir, "data/switchboard-3.db"));

        public async Task<Session> StartAsync(SignedReleaseFeedClient? feed = null)
        {
            var session = new Session(this);
            try
            {
                await session.StartAsync(feed);
                return session;
            }
            catch
            {
                await session.DisposeAsync();
                throw;
            }
        }

        public void Dispose()
        {
            if (Directory.Exists(Layout.RootPrefix)) Directory.Delete(Layout.RootPrefix, recursive: true);
            Assert.False(Directory.Exists(Layout.RootPrefix));
        }
    }

    private sealed class Session(Sandbox disk) : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly List<Task> _servers = [];
        private RootSupervisorCoordinator? _root;
        private X509Certificate2? _leaf;
        private SwitchBoardDaemonHost _host = null!;
        private HttpClient _client = null!;
        public Services Services { get; } = new();
        public SwitchBoardRuntime Runtime => _host.Runtime;

        public async Task StartAsync(SignedReleaseFeedClient? feed)
        {
            var layout = disk.Layout;
            var files = new RootFilesystem(layout.RootPrefix);
            files.EnsureDirectory(layout.RunRootDaemonDir);
            files.EnsureDirectory(layout.RunRootLocalDir);
            _root = new(layout, files, Services, disk.Clock, liveVerifyDuration: TimeSpan.Zero);
            foreach (var (path, kind) in new[] { (layout.DaemonSocketPath, IpcSocketKind.RootDaemon),
                (layout.LocalSocketPath, IpcSocketKind.RootLocal) })
            {
                var listener = new BoundedUdsServer(path, kind, new Peer(), _root.HandleRequestAsync, sandboxRoot: layout.RootPrefix);
                var task = listener.RunAsync(_stop.Token);
                _servers.Add(task);
                if (task.IsCompleted) await task;
            }
            using var certificates = ScopedRootCaGenerator.Generate(disk.Clock);
            _leaf = certificates.LeafCertificate.CopyWithPrivateKey(certificates.LeafKey);
            var options = new DaemonOptions
            {
                SandboxRoot = layout.RootPrefix,
                Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(layout.RootPrefix, disk.Clock),
                HttpsPort = 0,
                OverrideCertificate = _leaf,
            };
            var mac = new Mac(disk.Clock);
            var runtime = SwitchBoardRuntime.CreateForTesting(options.Runtime, new(
                Routes: mac, Interfaces: mac, Probe: mac, VersionProvider: mac, PostureSources: [], WatchedSetSources: [],
                UpdateFeed: feed));
            _host = new(options, runtime);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var started = await _host.StartAsync(timeout.Token);
            Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Code.ToString() : null);
            var pin = _leaf.RawData;
            _client = new HttpClient(new HttpClientHandler
            {
                UseProxy = false,
                UseCookies = false,
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                    cert is not null && cert.RawData.AsSpan().SequenceEqual(pin),
            })
            {
                BaseAddress = new Uri($"https://127.0.0.1:{_host.BoundHttpsPort}"),
                Timeout = TimeSpan.FromSeconds(10),
            };
        }

        public async Task<(Guid TokyoId, Guid SingaporeId)> SecretReferencesAsync()
        {
            var config = (await new SqliteNetworkConfigStore(disk.Store, disk.Clock).LoadActiveAsync()).Value!;
            Guid Reference(string name) => config.Exits.Single(e => e.Name.Value == name).SecretRef!.Value.Value;
            return (Reference("Tokyo 01"), Reference("Singapore 01"));
        }

        public Task<IssuedAccessTokenDto> IssueAsync(AccessPermission permission) =>
            ControlAsync<IssuedAccessTokenDto>(IpcCommandKind.AccessTokenIssue,
                HttpProjection.Json(new IssueTokenRequest($"fixture-{permission}", permission)));

        public async Task<T> ControlAsync<T>(IpcCommandKind command, string? payload = null) =>
            JsonSerializer.Deserialize(await RequestAsync(_host.ControlSocketPath, IpcSocketKind.DaemonControl, command, payload),
                DaemonHttpJsonContext.For<T>())!;

        public async Task<JsonElement> LocalStatusAsync() =>
            JsonElement.Parse(await RequestAsync(disk.Layout.LocalSocketPath, IpcSocketKind.RootLocal, IpcCommandKind.RootGetStatus));

        private static async Task<string> RequestAsync(string path, IpcSocketKind kind, IpcCommandKind command, string? payload = null)
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), deadline.Token);
            using var stream = new NetworkStream(socket);
            var request = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, command, Guid.NewGuid().ToString("N"), payload);
            await stream.WriteAsync(IpcFraming.EncodeRequest(request, kind).Value, deadline.Token);
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            await stream.ReadExactlyAsync(header, deadline.Token);
            var bytes = new byte[IpcFraming.ReadPayloadLength(header, kind).Value];
            await stream.ReadExactlyAsync(bytes, deadline.Token);
            var reply = IpcFraming.DecodeResponsePayload(bytes, kind).Value;
            Assert.Equal(request.RequestId, reply.RequestId);
            Assert.True(reply.Ok, reply.Error?.Code.ToString());
            return reply.PayloadJson!;
        }

        public async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, IssuedAccessTokenDto? bearer = null,
            object? body = null, string? cookie = null, string? csrf = null, string? cursor = null)
        {
            using var request = new HttpRequestMessage(method, path);
            if (body is not null) request.Content = JsonContent.Create(body);
            if (bearer is not null) request.Headers.Authorization = new("Bearer", bearer.PlaintextSecret);
            if (cookie is not null) request.Headers.Add("Cookie", cookie);
            if (csrf is not null) request.Headers.Add("X-SwitchBoard-Csrf", csrf);
            if (cursor is not null) request.Headers.Add("Last-Event-ID", cursor);
            return await _client.SendAsync(request, path == Events
                ? HttpCompletionOption.ResponseHeadersRead : HttpCompletionOption.ResponseContentRead);
        }

        public async Task<JsonElement> JsonAsync(HttpMethod method, string path, IssuedAccessTokenDto? bearer = null,
            object? body = null, HttpStatusCode expected = OK, string? cookie = null, string? csrf = null)
        {
            using var response = await SendAsync(method, path, bearer, body, cookie, csrf);
            Assert.True(expected == response.StatusCode, $"{method} {path} expected {expected}, received {response.StatusCode}");
            return expected == NoContent ? default : await ReadJsonAsync(response);
        }

        public async Task<StreamReader> StreamAsync(IssuedAccessTokenDto? bearer = null, string? cursor = null, string? cookie = null)
        {
            var response = await SendAsync(Get, Events, bearer, cookie: cookie, cursor: cursor);
            try
            {
                Assert.Equal(OK, response.StatusCode);
                Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
                return new EventReader(response, await response.Content.ReadAsStreamAsync());
            }
            catch
            {
                response.Dispose();
                throw;
            }
        }

        private sealed class EventReader(HttpResponseMessage response, Stream stream) : StreamReader(stream)
        {
            protected override void Dispose(bool disposing)
            {
                if (disposing) response.Dispose();
                base.Dispose(disposing);
            }
        }

        public ValueTask DisposeAsync() => new(StopAsync());

        public async Task StopAsync()
        {
            if (_stop.IsCancellationRequested) return;
            try
            {
                _client?.Dispose();
                if (_host is not null) await _host.DisposeAsync();
            }
            finally
            {
                _leaf?.Dispose();
                _stop.Cancel();
                try { await Task.WhenAll(_servers).WaitAsync(TimeSpan.FromSeconds(5)); }
                finally
                {
                    _stop.Dispose();
                    if (_root is not null) await _root.DisposeAsync();
                }
            }
        }
    }

    // Both sandbox listeners require kernel credentials matching the test process's account.
    private sealed class Peer : IPeerAuthenticator
    {
        private readonly MacPeerAuthenticator _credentials = new(ControlPeerAuthenticator.GetEffectiveUid());
        public PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind) =>
            _credentials.Authenticate(socket, IpcSocketKind.RootDaemon);
    }

    private sealed class Mac(TimeProvider clock) : IRouteSurveyGateway, IPrimaryInterfaceObserver,
        IDirectPathProbe, IRunningMacOsVersionProvider
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;

        public ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(int maxRoutes, CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<RouteSurveySnapshot>>(new RouteSurveySnapshot(clock.GetUtcNow(), "en7", false,
                [new("0.0.0.0/0", "192.0.2.1", "en7", "UG", true, false),
                 new("1.0.0.0/9", "192.0.2.1", "en7", "UG", false, false)]));

        public ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<PrimaryInterfaceSnapshot>>(new PrimaryInterfaceSnapshot(clock.GetUtcNow(), "en7", "test", true, []));

        public ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(TimeSpan timeout, CancellationToken cancellationToken) =>
            ValueTask.FromResult<Result<ProbeOutcome>>(ProbeOutcome.Inconclusive);
    }

    private sealed class ValidationGate
    {
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Reject { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    // TestEngine supplies the synthetic process and controller. Add controllable validation and reload.
    private sealed class Services : IRootRuntimeServices, IRootEngineController
    {
        public TestEngine Engine { get; } = new();
        public ValidationGate? HoldValidation { get; set; }
        public int Reloads { get; private set; }
        public IRootEngineController Controller => this;
        public event Action<long, int>? EngineProcessExited
        {
            add => Engine.EngineProcessExited += value;
            remove => Engine.EngineProcessExited -= value;
        }

        public async ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
            string expectedProviderRootPath, string geodataDir, CancellationToken ct)
        {
            if (HoldValidation is not { } gate)
                return await Engine.ValidateConfigOfflineAsync(engine, stagedConfigPath, expectedProviderRootPath, geodataDir, ct);
            gate.Entered.SetResult();
            await gate.Reject.Task.WaitAsync(TimeSpan.FromSeconds(8), ct);
            return new ValidationFailedError("Fixture rejected revision.");
        }

        public ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath, CancellationToken cancellationToken)
        {
            Reloads++;
            return ValueTask.FromResult(UnitResult.Success());
        }

        public Result<EngineExecutable> ResolveEngineExecutable() => Engine.ResolveEngineExecutable();
        public Result<string> VerifyEngineBinary(EngineExecutable engine) => Engine.VerifyEngineBinary(engine);
        public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) =>
            Engine.VerifyActiveConfigAssetsAsync(expectedRevision, allowPendingTransition, ct);
        public Result<string?> ResolveVerifiedEngineDigestForGeodata() => Engine.ResolveVerifiedEngineDigestForGeodata();
        public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(SwitchBoard.Network.Contracts.Configuration.GeodataKind kind,
            ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) => Engine.ValidateStagedGeodataOfflineAsync(kind, verifiedBytes, ct);
        public ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) =>
            Engine.StartEngineProcessAsync(engine, generation, expectedRevision, allowPendingTransition, ct);
        public UnitResult SendSigTerm(int pid) => Engine.SendSigTerm(pid);
        public UnitResult SendSigKill(int pid) => Engine.SendSigKill(pid);
        public Result<SystemProxyRestoreReport> RestoreSystemProxy() => Engine.RestoreSystemProxy();
        public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
            Engine.ApplySystemProxy(httpPort, socksPort, bypassHosts, generation);
        public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped) =>
            Engine.OpenGuardTunnel(blockIpv6, guardRoutes, onDropped);
        public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address) =>
            Engine.VerifyEngineTunnelInterface(engineInterfaceName, guardInterfaceName, expectedIpv4Address);
        public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort) =>
            Engine.VerifyEngineProxyListeners(enginePid, httpPort, socksPort);
        public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
            Engine.ReadPrimaryGateways(guardInterfaceName, engineInterfaceName);
        public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) => Engine.OpenSessionDns(dnsTargetIpv4);
        public ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken) => Engine.GetVersionAsync(cancellationToken);
        public ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken) => Engine.GetTunnelDeviceAsync(cancellationToken);
        public ValueTask<Result<IReadOnlyList<ProxyGroupSnapshot>>> GetProxyGroupSnapshotsAsync(CancellationToken cancellationToken) =>
            Engine.GetProxyGroupSnapshotsAsync(cancellationToken);
        public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken cancellationToken) =>
            Engine.SelectProxyAsync(groupName, proxyName, cancellationToken);
        public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken cancellationToken) =>
            Engine.ListProxyGroupsAsync(cancellationToken);
        public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout, CancellationToken cancellationToken) =>
            Engine.TestSingleExitDelayAsync(exitName, testUrl, timeout, cancellationToken);
    }
}
