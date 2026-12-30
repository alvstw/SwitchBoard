using SwitchBoard.Kernel;
using SwitchBoard.Machine.Abstractions;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Access;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Application.Messaging;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class ApplicationServicesTests
{
    private static readonly ActorDto Operator = new(ActorKind.LocalOperator, "uid:501", Administer);

    [Fact]
    public async Task BusAppendsSequentialChainedRowsAndVerificationStopsAtTheFirstTamperedRow()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var bus = Assert.IsType<StaticMessageBus>(app.Runtime.Bus);
        var location = new StorageLocation(app.StorePath);
        var repository = new SqliteControlAuditRepository(location, app.Clock);
        var issuedIds = new List<Guid>();
        var issuedSecrets = new List<string>();
        for (var i = 1; i <= 3; i++)
        {
            var context = new ControlActionContext(Operator, $"request-{i}", app.Clock.GetUtcNow());
            var issued = await bus.SendAsync(new IssueAccessTokenCommand($"reader-{i}", Observe, null, context));
            Assert.True(issued.IsSuccess);
            issuedIds.Add(issued.Value.Token.Id);
            issuedSecrets.Add(issued.Value.PlaintextSecret);
        }

        var entries = (await repository.QueryAsync(0, 10)).Value;
        Assert.Equal([1L, 2L, 3L], entries.Select(row => row.Sequence));
        Assert.Equal(["access-token:reader-1", "access-token:reader-2", "access-token:reader-3"], entries.Select(row => row.Target));
        var previous = new string('0', 64);
        for (var i = 0; i < entries.Count; i++)
        {
            var row = entries[i];
            Assert.Equal(ControlActionKind.AccessTokenIssued, row.ActionKind);
            Assert.True(row.Succeeded && row.VerifyDigest());
            Assert.NotNull(row.Detail);
            Assert.Contains("permission=Observe", row.Detail, StringComparison.Ordinal);
            Assert.Contains("expires=never", row.Detail, StringComparison.Ordinal);
            Assert.Contains($"id={issuedIds[i]:D}", row.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain(issuedSecrets[i], row.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("sb_", row.Detail, StringComparison.Ordinal);
            Assert.Equal(previous, row.PreviousDigest.Value);
            previous = row.EntryDigest.Value;
        }
        var valid = (await bus.SendAsync(new VerifyAuditChainCommand())).Value;
        Assert.True(valid.ChainValid && valid.AnchorMatched);
        Assert.Equal(3, valid.VerifiedEntryCount);

        // The third row cannot be rehydrated. A streaming verifier must stop at row two before reaching it.
        var tamper = new StoreMigrator(location, [new AlterAuditRows()], app.Clock);
        Assert.True((await tamper.MigrateAsync()).IsSuccess);
        var invalid = (await bus.SendAsync(new VerifyAuditChainCommand())).Value;
        Assert.False(invalid.ChainValid);
        Assert.False(invalid.AnchorMatched);
        Assert.Equal(1, invalid.VerifiedEntryCount);
        Assert.Equal("Entry digest mismatch at sequence 2.", invalid.FailureDetail);
    }

    [Fact]
    public void LoginNonceIsSingleUseAndExpiresAtThirtyMonotonicSecondsWithUtcFrozen()
    {
        var clock = new TestClock();
        var sessions = new BrowserSessionService(clock);
        var usable = sessions.IssueLoginNonce(Operator).Value;
        var expiring = sessions.IssueLoginNonce(Operator).Value;
        Assert.Equal(clock.GetUtcNow().AddSeconds(30), usable.ExpiresAtUtc);
        clock.Advance(TimeSpan.FromSeconds(30) - TimeSpan.FromTicks(1));
        Assert.True(sessions.ExchangeLoginNonce(usable.Nonce).IsSuccess);
        Assert.Equal(ErrorCode.Unauthorized, sessions.ExchangeLoginNonce(usable.Nonce).Error.Code);
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal(ErrorCode.Unauthorized, sessions.ExchangeLoginNonce(expiring.Nonce).Error.Code);
    }

    [Fact]
    public void StreamReservesExactlyThirtyTwoSlotsAndReturnsThemOnCancellation()
    {
        var hub = new EventStreamHub();
        using var stop = new CancellationTokenSource();
        for (var i = 0; i < 32; i++)
            Assert.True(hub.SubscribeSequenced(Observe, stop.Token).IsSuccess);
        Assert.Equal(ErrorCode.Unavailable, hub.SubscribeSequenced(Administer).Error.Code);
        stop.Cancel();
        Assert.Equal(0, hub.ActiveSubscriberCount);
        using var next = new CancellationTokenSource();
        Assert.True(hub.SubscribeSequenced(Operate, next.Token).IsSuccess);
        next.Cancel();
    }

    [Fact]
    public async Task StreamFiltersLiveAndReplayedEventsAndRequiresResyncWhenHistoryIsLost()
    {
        var clock = new TestClock();
        var hub = new EventStreamHub();
        var epoch = hub.CurrentWatermark.Epoch;
        Assert.Equal(0, hub.CurrentWatermark.Sequence);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        await using var reader = hub.SubscribeSequenced(Observe, timeout.Token).Value.GetAsyncEnumerator();
        void Publish(AccessPermission level) => hub.Publish(new("changed", level, clock.GetUtcNow(), "fixture"));
        Publish(Observe);
        Publish(Administer);
        Publish(Operate);
        Publish(Observe);
        Assert.True(await reader.MoveNextAsync());
        var first = reader.Current.EventId;
        Assert.Equal($"{epoch}:1", first);
        Assert.True(await reader.MoveNextAsync());
        Assert.Equal($"{epoch}:4", reader.Current.EventId);
        Assert.Equal(new StreamWatermarkDto(epoch, 4), hub.CurrentWatermark);
        var replay = hub.ReplaySince(first, Operate);
        Assert.False(replay.ResyncRequired);
        Assert.Equal([3L, 4L], replay.Events.Select(e => e.Sequence));
        Assert.Equal([2L, 3L, 4L], hub.ReplaySince(first, Administer).Events.Select(e => e.Sequence));
        Assert.True(hub.ReplaySince("other:1", Observe).ResyncRequired);
        for (var i = 4; i < EventStreamHub.RingCapacity + 1; i++) Publish(Observe);
        Assert.False(hub.ReplaySince(first, Observe).ResyncRequired);
        Publish(Observe);
        var expired = hub.ReplaySince(first, Observe);
        Assert.True(expired.ResyncRequired);
        Assert.Empty(expired.Events);
    }

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    [InlineData(Administer)]
    public async Task OnlyAdministerSeesAccountNamesInMembersAndDetail(AccessPermission permission)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var posture = (await app.Runtime.Bus.SendAsync(new GetMachinePostureQuery(permission))).Value;
        var admins = Assert.Single(posture.Readings, r => r.Protection == Protection.Administrators);
        Assert.Equal(1, admins.MemberCount);
        if (permission == Administer)
        {
            Assert.Equal(["fixture-admin"], admins.Members);
            Assert.Contains("fixture-admin", admins.Detail);
        }
        else
        {
            Assert.Null(admins.Members);
            Assert.Equal("Administrator account names require Administer permission.", admins.Detail);
        }
    }

    [Fact]
    public async Task ApprovalRescansAndRefusesDriftWithoutSavingOrPinning()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var inventory = new MutableInventory();
        var anchor = new RecordingAnchor();
        var location = new StorageLocation(app.StorePath);
        var baselines = new SqliteMachineBaselineRepository(location);
        var host = new MachineTamperingHost([inventory], inventory, baselines, anchor,
            new SqliteFsmTransitionStore(location, app.Clock), app.Runtime.Events, app.Clock);
        var seen = (await host.GetTamperingAsync()).Value.ObservedInventoryDigest;
        Assert.NotNull(seen);
        inventory.Changed = true;
        var command = new PrepareMachineTamperingApprovalCommand(seen, new(Operator, "approval", app.Clock.GetUtcNow()));
        var refused = await host.PrepareApprovalAsync(command);
        Assert.Equal(ErrorCode.InventoryNotAsSeen, refused.Error.Code);
        Assert.Empty((await baselines.GetCurrentAsync()).Value.Sets);
        Assert.Equal(0, anchor.Pins);
        var current = (await host.GetTamperingAsync()).Value.ObservedInventoryDigest;
        Assert.NotNull(current);
        Assert.NotEqual(seen, current);
        Assert.True((await host.PrepareApprovalAsync(command with { SeenDigest = current })).IsSuccess);
        Assert.Equal(0, anchor.Pins);
    }

    [Fact]
    public async Task OfflineTraceUsesFirstMatchAndRecordsSkippedMatchesWithoutWritesOrLiveObservations()
    {
        await using var app = await DaemonSandbox.StartAsync();
        await app.ConfigureAsync(await app.IssueAsync(Administer));
        var bus = app.Runtime.Bus;
        var audit = (await bus.SendAsync(new QueryAuditLogQuery())).Value;
        var watermark = app.Runtime.Events.CurrentWatermark;
        var observations = app.Engine.Observations;
        // Pin a SQLite read transaction so any writer must append frames to the WAL during tracing.
        var store = new SqliteControlAuditRepository(new StorageLocation(app.StorePath), app.Clock);
        await using var read = store.StreamOrderedAsync().GetAsyncEnumerator();
        Assert.True(await read.MoveNextAsync());
        var wal = app.StorePath + "-wal";
        var length = new FileInfo(wal).Length;

        var trace = (await bus.SendAsync(new TraceRouteCommand(new("git.example.com")))).Value;
        Assert.Equal(RouteTraceOutcome.Matched, trace.Outcome);
        Assert.Equal(0, trace.WinningRuleIndex);
        Assert.Equal([2, 3], trace.SkippedMatchingRuleIndices);
        Assert.Equal(RuleKind.Domain, Assert.Single(trace.EvaluatedSteps).Kind);
        Assert.Equal(1, trace.SourceRevision);
        Assert.Equal(length, new FileInfo(wal).Length);
        Assert.Equal(observations, app.Engine.Observations);
        Assert.Equal(watermark, app.Runtime.Events.CurrentWatermark);
        var after = (await bus.SendAsync(new QueryAuditLogQuery())).Value;
        Assert.Equal(audit.TipSequence, after.TipSequence);
        Assert.Equal(audit.TipDigestHex, after.TipDigestHex);
    }

    [Theory]
    [InlineData(RuleKind.ProcessName)]
    [InlineData(RuleKind.GeoIp)]
    public async Task MissingEvidenceBeforeCatchAllCannotChooseAWinner(RuleKind predicate)
    {
        await using var app = DaemonSandbox.Offline();
        var request = new RouteTraceRequestDto("unmatched.example.test", DraftCanonicalSnapshotJson: app.Snapshot(second: predicate));
        var trace = (await app.Runtime.Bus.SendAsync(new TraceRouteCommand(request))).Value;
        Assert.Equal(RouteTraceOutcome.Inconclusive, trace.Outcome);
        Assert.Null(trace.WinningRuleIndex);
        Assert.Contains(predicate.ToString(), trace.MissingEvidence);
        Assert.Equal(PredicateTruth.Unknown, trace.EvaluatedSteps[1].Evaluation);
        Assert.Equal(RuleKind.Match, trace.EvaluatedSteps[^1].Kind);
        Assert.Equal(PredicateTruth.True, trace.EvaluatedSteps[^1].Evaluation);
        Assert.False(File.Exists(app.StorePath));
        Assert.Equal(0, app.Runtime.Events.CurrentWatermark.Sequence);
    }

    [Theory]
    [InlineData("127.0.0.1", RoutingMode.Rule, RouteTraceOutcome.LocalBypass)]
    [InlineData("10.0.0.1", RoutingMode.Rule, RouteTraceOutcome.LocalBypass)]
    [InlineData("foo.localhost", RoutingMode.Rule, RouteTraceOutcome.LocalBypass)]
    [InlineData("127.0.0.1", RoutingMode.Global, RouteTraceOutcome.LocalBypass)]
    [InlineData("git.example.com", RoutingMode.Direct, RouteTraceOutcome.ModeInapplicable)]
    public async Task TraceBypassesLocalAddressesAndDirectMode(string input, RoutingMode mode, RouteTraceOutcome expected)
    {
        await using var app = DaemonSandbox.Offline();
        var request = new RouteTraceRequestDto(input, DraftCanonicalSnapshotJson: app.Snapshot(mode));
        var trace = (await app.Runtime.Bus.SendAsync(new TraceRouteCommand(request))).Value;
        Assert.Equal(expected, trace.Outcome);
        Assert.Equal(expected == RouteTraceOutcome.LocalBypass, trace.LocalAddressBypass);
        Assert.Null(trace.WinningRuleIndex);
        Assert.Empty(trace.EvaluatedSteps);
        Assert.False(File.Exists(app.StorePath));
        Assert.Equal(0, app.Runtime.Events.CurrentWatermark.Sequence);
    }

    [Fact]
    public async Task TraceResolvesGlobalRoutingTargetWithoutEvaluatingOrderedRules()
    {
        await using var app = DaemonSandbox.Offline();
        var request = new RouteTraceRequestDto("git.example.com", DraftCanonicalSnapshotJson: app.Snapshot(RoutingMode.Global));
        var trace = (await app.Runtime.Bus.SendAsync(new TraceRouteCommand(request))).Value;
        Assert.Equal(RoutingMode.Global, trace.RoutingMode);
        Assert.Equal(RouteTraceOutcome.Matched, trace.Outcome);
        Assert.Null(trace.WinningRuleIndex);
        Assert.Empty(trace.EvaluatedSteps);
        Assert.Equal(["Work"], trace.GroupChain);
        Assert.Contains("LiveGlobalSelection", trace.MissingEvidence);
        Assert.Equal(0, trace.EngineGeneration);
    }

    [Fact]
    public async Task MapPinsPagesToTheObservedSelectionAndRedactsLabelsAndMatchersByPermission()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        await app.ConfigureAsync(admin);
        var bus = app.Runtime.Bus;
        var first = (await bus.SendAsync(new GetRoutingMapQuery(Administer, Limit: 2))).Value;
        Assert.True(first.Truncated);
        Assert.Equal(4, first.TotalRuleCount);
        Assert.Equal(2, first.ReturnedRuleCount);
        Assert.Equal([0, 1], first.Rules.Select(r => r.RuleIndex));
        Assert.Equal("git.example.com", first.Rules[0].MatchValue);
        Assert.Equal(RuleKind.Domain, first.Rules[0].Kind);
        var group = Assert.Single(first.Groups);
        Assert.Equal("Work", group.Label);
        Assert.Equal(2, group.MemberRefs.Count);
        Assert.Equal(RoutingSelectionSource.Observed, group.SelectionSource);
        var selected = first.Destinations.Single(d => d.Id == group.SelectedRef);
        Assert.Equal("Singapore 01", selected.Label);
        Assert.Equal("singapore.example.test", selected.ServerHost);
        Assert.Equal(2, first.DestinationCounts[selected.Id]);
        Assert.NotNull(first.NextCursor);
        var next = new GetRoutingMapQuery(Administer, first.NextCursor, 2);
        var last = (await bus.SendAsync(next)).Value;
        Assert.Equal(first.SnapshotId, last.SnapshotId);
        Assert.Equal([2, 3], last.Rules.Select(r => r.RuleIndex));
        Assert.Equal(first.DestinationCounts, last.DestinationCounts);
        Assert.False(last.Truncated);
        Assert.Null(last.NextCursor);
        foreach (var level in new[] { Observe, Operate })
        {
            var redacted = (await bus.SendAsync(new GetRoutingMapQuery(level))).Value;
            var groupEntry = Assert.Single(redacted.Groups);
            Assert.Equal("Work", groupEntry.Label);
            Assert.Equal(group.SelectedRef, groupEntry.SelectedRef);
            Assert.All(redacted.Destinations, exit =>
            {
                Assert.False(string.IsNullOrWhiteSpace(exit.Label));
                Assert.Null(exit.Protocol);
                Assert.Null(exit.ServerHost);
                Assert.Null(exit.Port);
            });
            Assert.All(redacted.Rules, rule =>
            {
                Assert.Equal("restricted", rule.MatcherSummary);
                Assert.Null(rule.Kind);
                Assert.Null(rule.MatchValue);
            });
        }
        await app.JsonAsync(HttpMethod.Put, "/v1/network/routing/groups/Work/select", admin, new { proxyName = "Tokyo 01" });
        Assert.Equal(ErrorCode.Conflict, (await bus.SendAsync(next)).Error.Code);
    }

    [Fact]
    public async Task AuditedCommandFailureOmitsErrorMessageAndSanitizesSecretsAndControlCharacters()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var location = new StorageLocation(app.StorePath);
        var repository = new SqliteControlAuditRepository(location, app.Clock);
        var recorder = new AuditRecorder(repository, new NoOpAuditAnchor(), app.Clock);
        var context = new ControlActionContext(Operator, "audit-sanitize", app.Clock.GetUtcNow());

        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, "alpha\nbeta\tgamma"), null)).IsSuccess);
        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, "token sb_secret_value"), null)).IsSuccess);
        Assert.True((await recorder.RecordAsync(
            new FakeAuditedCommand(context, "mode=Watch"),
            new UnavailableError("secret sb_leaked_password"))).IsSuccess);
        Assert.True((await recorder.RecordAsync(
            new FakeAuditedCommand(context, "contains sb_token"),
            new ConflictError("never leak this"))).IsSuccess);

        var rows = (await repository.QueryAsync(0, 10)).Value;
        Assert.Equal(4, rows.Count);
        Assert.Equal("alpha beta gamma", rows[0].Detail);
        Assert.Equal("[redacted]", rows[1].Detail);
        Assert.Equal("Unavailable: mode=Watch failed.", rows[2].Detail);
        Assert.DoesNotContain("sb_leaked_password", rows[2].Detail, StringComparison.Ordinal);
        Assert.Equal("Conflict: Control action failed.", rows[3].Detail);
        Assert.DoesNotContain("never leak this", rows[3].Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AuditRecorderHandlesSurrogateBoundaryAndUnpairedSurrogatesWithoutDroppingRows()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var location = new StorageLocation(app.StorePath);
        var repository = new SqliteControlAuditRepository(location, app.Clock);
        var recorder = new AuditRecorder(repository, new NoOpAuditAnchor(), app.Clock);
        var context = new ControlActionContext(Operator, "audit-surrogate", app.Clock.GetUtcNow());

        var splitEmoji = "a" + string.Concat(Enumerable.Repeat("😀", 400));
        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, splitEmoji), null)).IsSuccess);
        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, "lone \uD800 high"), null)).IsSuccess);
        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, "lone \uDC00 low"), null)).IsSuccess);
        Assert.True((await recorder.RecordAsync(new FakeAuditedCommand(context, "pair \uD800"), new InvalidValueError("refused"))).IsSuccess);

        var rows = (await repository.QueryAsync(0, 10)).Value;
        Assert.Equal(4, rows.Count);
        foreach (var row in rows)
        {
            Assert.True(row.VerifyDigest());
            Assert.NotNull(row.Detail);
            Assert.False(char.IsHighSurrogate(row.Detail[^1]));
            for (var i = 0; i < row.Detail.Length; i++)
            {
                if (char.IsHighSurrogate(row.Detail[i]) && i + 1 < row.Detail.Length && char.IsLowSurrogate(row.Detail[i + 1]))
                {
                    i++;
                    continue;
                }

                Assert.False(char.IsSurrogate(row.Detail[i]));
            }
        }
        Assert.Equal(511, rows[0].Detail!.Length);
        Assert.Equal("lone   high", rows[1].Detail);
        Assert.Equal("lone   low", rows[2].Detail);
    }

    private sealed class FakeAuditedCommand(ControlActionContext context, string detail) : IAuditedCommand
    {
        public ControlActionContext Context => context;
        public ControlActionKind ActionKind => ControlActionKind.RecoveryModeChanged;
        public string Target => "recovery-mode:Watch";
        public string? DescribeAuditDetail(object? outcome, Error? failure) => detail;
    }

    [Fact]
    public async Task GlobalRoutingEndpointsSyncOnApplyAndEnforceModeTargetAndPermissions()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var operate = await app.IssueAsync(Operate);
        var observe = await app.IssueAsync(Observe);

        // Rule mode active: live Global switch must be refused.
        await app.ConfigureAsync(admin);
        var inactive = await app.SendAsync(HttpMethod.Put, "/v1/network/routing/global", operate, new { target = "Work" });
        Assert.Equal(System.Net.HttpStatusCode.UnprocessableEntity, inactive.StatusCode);

        // Apply Global mode: post-commit sync pushes GlobalTarget to engine GLOBAL selector.
        var applyGlobal = await app.JsonAsync(
            HttpMethod.Put,
            "/v1/network/config",
            admin,
            new
            {
                clientRequestKey = "global-1",
                expectedActiveRevision = 1,
                summary = "Switch to Global",
                canonicalSnapshotJson = app.Snapshot(RoutingMode.Global),
            },
            System.Net.HttpStatusCode.Accepted);
        Assert.Equal("Pending", applyGlobal.GetProperty("outcome").GetString());
        var applyGlobalSettled = await app.WaitForOperationAsync(applyGlobal.GetProperty("operationId").GetGuid(), admin);
        Assert.Equal("Committed", applyGlobalSettled.GetProperty("outcome").GetString());
        Assert.Equal("Work", app.Engine.GlobalSelected);
        Assert.True(app.Engine.GlobalSelectCalls >= 1);

        var configSummary = await app.JsonAsync(HttpMethod.Get, "/v1/network/config", observe);
        Assert.Equal("Work", configSummary.GetProperty("globalTarget").GetString());

        var globalState = await app.JsonAsync(HttpMethod.Get, "/v1/network/routing/global", observe);
        Assert.Equal("Global", globalState.GetProperty("routingMode").GetString());
        Assert.Equal("Work", globalState.GetProperty("configuredTarget").GetString());
        Assert.Equal("Work", globalState.GetProperty("selectedTarget").GetString());
        Assert.Equal("Observed", globalState.GetProperty("selectionSource").GetString());

        // Observe cannot mutate live Global selection.
        var forbidden = await app.SendAsync(HttpMethod.Put, "/v1/network/routing/global", observe, new { target = "Tokyo 01" });
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, forbidden.StatusCode);

        // Built-in / unknown targets are refused.
        foreach (var (bad, expectedStatus) in new[]
        {
            ("DIRECT", System.Net.HttpStatusCode.BadRequest),
            ("REJECT", System.Net.HttpStatusCode.BadRequest),
            ("PASS", System.Net.HttpStatusCode.BadRequest),
            ("GLOBAL", System.Net.HttpStatusCode.BadRequest),
            ("Unknown", System.Net.HttpStatusCode.UnprocessableEntity),
        })
        {
            var refused = await app.SendAsync(HttpMethod.Put, "/v1/network/routing/global", operate, new { target = bad });
            Assert.Equal(expectedStatus, refused.StatusCode);
        }

        // Map includes GlobalRouting and selection version increments on live switch.
        var beforeMap = (await app.Runtime.Bus.SendAsync(new GetRoutingMapQuery(Administer))).Value;
        Assert.NotNull(beforeMap.GlobalRouting);
        Assert.Equal("Work", beforeMap.GlobalRouting.SelectedTarget);

        var switched = await app.JsonAsync(HttpMethod.Put, "/v1/network/routing/global", operate, new { target = "Tokyo 01" });
        Assert.Equal("Tokyo 01", switched.GetProperty("selectedTarget").GetString());
        Assert.Equal("Tokyo 01", switched.GetProperty("resolvedExit").GetString());
        Assert.Equal("Observed", switched.GetProperty("selectionSource").GetString());
        Assert.NotNull(switched.GetProperty("manualOverridePauseUntilUtc").GetString());

        var auditRows = (await new SqliteControlAuditRepository(new StorageLocation(app.StorePath), app.Clock).QueryAsync(0, 100)).Value;
        var globalAudit = auditRows.Where(row => row.Target == "global-routing").ToList();
        Assert.Contains(globalAudit, row => row.Succeeded && row.Detail is not null && row.Detail.Contains("target=Tokyo 01", StringComparison.Ordinal));
        var failedGlobal = globalAudit.Where(row => !row.Succeeded).ToList();
        Assert.NotEmpty(failedGlobal);
        Assert.All(failedGlobal, row =>
        {
            Assert.NotNull(row.Detail);
            Assert.Contains("select global target failed.", row.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("Unknown", row.Detail, StringComparison.Ordinal);
        });

        var afterMap = (await app.Runtime.Bus.SendAsync(new GetRoutingMapQuery(Administer))).Value;
        Assert.Equal("Tokyo 01", afterMap.GlobalRouting?.SelectedTarget);
        Assert.True(afterMap.SelectionVersion > beforeMap.SelectionVersion);

        // Active trace must reflect the live Global switch, not the stale configured default.
        var trace = await app.JsonAsync(HttpMethod.Post, "/v1/network/routing/trace", admin, new { input = "git.example.com" });
        Assert.Equal("Global", trace.GetProperty("routingMode").GetString());
        Assert.Equal("Matched", trace.GetProperty("outcome").GetString());
        Assert.Equal("Tokyo 01", trace.GetProperty("resolvedDestination").GetString());
        Assert.Equal(0, trace.GetProperty("groupChain").GetArrayLength());

        // Rollback to Global rev 2 syncs and reads back its GlobalTarget.
        var callsBeforeReconcile = app.Engine.GlobalSelectCalls;
        var observationsBeforeReconcile = app.Engine.Observations;
        var applySecond = await app.JsonAsync(
            HttpMethod.Put,
            "/v1/network/config",
            admin,
            new
            {
                clientRequestKey = "global-2",
                expectedActiveRevision = 2,
                summary = "Switch to Global rev 3",
                canonicalSnapshotJson = app.Snapshot(RoutingMode.Rule),
            },
            System.Net.HttpStatusCode.Accepted);
        Assert.Equal("Pending", applySecond.GetProperty("outcome").GetString());
        var applySecondSettled = await app.WaitForOperationAsync(applySecond.GetProperty("operationId").GetGuid(), admin);
        Assert.Equal("Committed", applySecondSettled.GetProperty("outcome").GetString());
        var rollback = await app.JsonAsync(
            HttpMethod.Post,
            "/v1/network/config/rollback",
            admin,
            new { clientRequestKey = "global-rb", expectedActiveRevision = 3, targetRevision = 2 },
            System.Net.HttpStatusCode.Accepted);
        Assert.Equal("Pending", rollback.GetProperty("outcome").GetString());
        var rollbackSettled = await app.WaitForOperationAsync(rollback.GetProperty("operationId").GetGuid(), admin);
        Assert.Equal("RolledBack", rollbackSettled.GetProperty("outcome").GetString());
        Assert.Equal("Work", app.Engine.GlobalSelected);
        Assert.True(app.Engine.GlobalSelectCalls > callsBeforeReconcile);
        Assert.True(app.Engine.Observations > observationsBeforeReconcile);

        // Startup reconciliation promotes a diverged Global revision and syncs/reads back its GlobalTarget.
        await app.JsonAsync(HttpMethod.Put, "/v1/network/routing/global", operate, new { target = "Tokyo 01" });
        Assert.Equal("Tokyo 01", app.Engine.GlobalSelected);
        var diverge = new StoreMigrator(new StorageLocation(app.StorePath), [new DivergeActiveRevision()], app.Clock);
        Assert.True((await diverge.MigrateAsync()).IsSuccess);
        var callsBeforeStartupReconcile = app.Engine.GlobalSelectCalls;
        var observationsBeforeStartupReconcile = app.Engine.Observations;
        var reconciled = await app.Runtime.Bus.SendAsync(new ReconcileNetworkStartupCommand());
        Assert.True(reconciled.IsSuccess, reconciled.IsFailure ? reconciled.Error.Message : null);
        Assert.Equal("Work", app.Engine.GlobalSelected);
        Assert.True(app.Engine.GlobalSelectCalls > callsBeforeStartupReconcile);
        Assert.True(app.Engine.Observations > observationsBeforeStartupReconcile);
        var reconciledConfig = await app.JsonAsync(HttpMethod.Get, "/v1/network/config", observe);
        Assert.Equal(2, reconciledConfig.GetProperty("activeRevision").GetInt64());
    }

    [Fact]
    public async Task LegacyActiveGlobalRoutingReadsDirectAndTracesInconclusiveWhenUnobserved()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var observe = await app.IssueAsync(Observe);
        await app.ConfigureAsync(admin);

        // Simulate an upgraded alpha.13 database whose active revision is Global without globalTarget.
        var migrate = new StoreMigrator(new StorageLocation(app.StorePath), [new RewriteRev1ToLegacyGlobal()], app.Clock);
        Assert.True((await migrate.MigrateAsync()).IsSuccess);
        app.Engine.GlobalMembersOverride = ["DIRECT", "REJECT", "Work", "Tokyo 01", "Singapore 01"];
        app.Engine.SetGlobalSelected("DIRECT");

        var groups = await app.JsonAsync(HttpMethod.Get, "/v1/network/routing/groups", observe);
        Assert.Single(groups.EnumerateArray());

        var map = await app.JsonAsync(HttpMethod.Get, "/v1/network/routing/map", observe);
        var mapGlobal = map.GetProperty("globalRouting");
        Assert.Equal("DIRECT", mapGlobal.GetProperty("selectedTarget").GetString());
        Assert.Equal("Direct", mapGlobal.GetProperty("resolutionStatus").GetString());
        Assert.Equal("Observed", mapGlobal.GetProperty("selectionSource").GetString());

        var globalState = await app.JsonAsync(HttpMethod.Get, "/v1/network/routing/global", observe);
        Assert.Equal(System.Text.Json.JsonValueKind.Null, globalState.GetProperty("configuredTarget").ValueKind);
        Assert.Equal("DIRECT", globalState.GetProperty("selectedTarget").GetString());
        Assert.Equal("DIRECT", globalState.GetProperty("resolvedExit").GetString());
        Assert.Equal("Direct", globalState.GetProperty("resolutionStatus").GetString());
        Assert.Equal("Observed", globalState.GetProperty("selectionSource").GetString());

        var trace = await app.JsonAsync(HttpMethod.Post, "/v1/network/routing/trace", admin, new { input = "git.example.com" });
        Assert.Equal("Matched", trace.GetProperty("outcome").GetString());
        Assert.Equal("DIRECT", trace.GetProperty("resolvedDestination").GetString());
        Assert.Equal("Direct", trace.GetProperty("destinationStatus").GetString());
        Assert.Equal(0, trace.GetProperty("missingEvidence").GetArrayLength());

        app.Engine.HideGlobalSelector = true;
        var unobserved = await app.JsonAsync(HttpMethod.Post, "/v1/network/routing/trace", admin, new { input = "git.example.com" });
        Assert.Equal("Inconclusive", unobserved.GetProperty("outcome").GetString());
        Assert.Contains("LiveGlobalSelection", unobserved.GetProperty("missingEvidence").EnumerateArray().Select(e => e.GetString()));
    }

    private sealed class DivergeActiveRevision : IStoreMigration
    {
        public string OwnerName => "TestReconcile";
        public int TargetVersion => 1;
        public IReadOnlyList<string> Statements =>
        [
            "UPDATE cfg_revision_state SET active_revision_no = 1 WHERE id = 1;",
        ];
    }

    private sealed class RewriteRev1ToLegacyGlobal : IStoreMigration
    {
        public string OwnerName => "TestLegacyGlobal";
        public int TargetVersion => 1;
        public IReadOnlyList<string> Statements =>
        [
            "UPDATE cfg_revisions SET canonical_snapshot_json = replace(canonical_snapshot_json, '\"interfaceName\":null,\"mode\":1,\"ipv6\":false', '\"interfaceName\":null,\"mode\":2,\"ipv6\":false') WHERE revision_no = 1;",
            "UPDATE cfg_engine_settings SET basic_json = replace(basic_json, '\"mode\":1,\"ipv6\":false', '\"mode\":2,\"ipv6\":false') WHERE id = 1;",
        ];
    }

    private sealed class NoOpAuditAnchor : IAuditAnchorPort
    {
        public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadTipAsync(CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(Result.Success<(long Sequence, string DigestHex)?>(null));

        public ValueTask<UnitResult> AdvanceTipAsync(
            long sequence, string previousDigestHex, string entryDigestHex, CancellationToken cancellationToken = default) =>
            ValueTask.FromResult(UnitResult.Success());
    }

    private sealed class AlterAuditRows : IStoreMigration
    {
        public string OwnerName => "Test";
        public int TargetVersion => 1;
        public IReadOnlyList<string> Statements =>
        [
            "UPDATE audit_entries SET target = 'altered' WHERE sequence = 2;",
            "UPDATE audit_entries SET action_kind = 999 WHERE sequence = 3;",
        ];
    }

    private sealed class MutableInventory : IWatchedSetSource, IRunningMacOsVersionProvider
    {
        public string Name => "fixture";
        public string Source => Name;
        public WatchedSet Set => WatchedSet.LaunchItems;
        public VerifiedVersions VerifiedOn => VerifiedVersions.Of("27", "27");
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
        public bool Changed { get; set; }
        public ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SetReading.Of(Set,
                Changed ? [new(MemberIdentity.Create("fixture").Value, Fingerprint.Of("changed"u8))] : [], Source, atUtc, Name));
    }

    private sealed class RecordingAnchor : IBaselineAnchorGateway
    {
        public int Pins { get; private set; }
        public ValueTask<Result<Fingerprint?>> ReadPinnedDigestAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(Result.Success<Fingerprint?>(null));
        public ValueTask<RootAnchorStatus> VerifyAsync(MachineBaseline baseline, CancellationToken cancellationToken) =>
            ValueTask.FromResult(RootAnchorStatus.Missing);
        public ValueTask<UnitResult> PinAsync(Fingerprint anchorDigest, CancellationToken cancellationToken)
        {
            Pins++;
            return ValueTask.FromResult(UnitResult.Success());
        }
    }
}
