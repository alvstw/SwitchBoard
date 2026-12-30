using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Runtime;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class DaemonRootLiveIntegrationTests
{
    [Fact]
    public async Task SupervisorReportsAndConfirmsMultiMemberSelectionsThenUnsealsForOperate()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var op = await app.IssueAsync(Operate);
        var status = await app.JsonAsync(HttpMethod.Get, "/v1/network/status", op);
        Assert.True(status.GetProperty("supervisorReachable").GetBoolean());
        await app.ConfigureAsync(admin);
        Assert.Equal("utun43", app.Engine.LastInstalledSplitInterface);
        Assert.Equal(16, app.Engine.LastInstalledSplitRouteCount);

        const string routing = "/v1/network/routing";
        var groups = await app.JsonAsync(HttpMethod.Get, routing + "/groups", op);
        var group = Assert.Single(groups.EnumerateArray());
        Assert.Equal("Work", group.GetProperty("name").GetString());
        Assert.Equal(["Tokyo 01", "Singapore 01"], group.GetProperty("candidates").EnumerateArray().Select(c => c.GetString()));
        Assert.Equal("Singapore 01", group.GetProperty("selectedProxy").GetString());
        Assert.Equal("Observed", group.GetProperty("selectionSource").GetString());
        var map = await app.JsonAsync(HttpMethod.Get, routing + "/map", admin);
        var work = Assert.Single(map.GetProperty("groups").EnumerateArray());
        Assert.Equal("Work", work.GetProperty("label").GetString());
        Assert.Equal("Observed", work.GetProperty("selectionSource").GetString());
        var selected = work.GetProperty("selectedRef").GetString();
        var destination = map.GetProperty("destinations").EnumerateArray().Single(d => d.GetProperty("id").GetString() == selected);
        Assert.Equal("Singapore 01", destination.GetProperty("label").GetString());

        var selection = await app.JsonAsync(HttpMethod.Put, routing + "/groups/Work/select", op, new { proxyName = "Tokyo 01" });
        Assert.True(app.Engine.ReadBackAfterSelect);
        Assert.Equal("Tokyo 01", selection.GetProperty("selectedProxy").GetString());
        Assert.Equal("Observed", selection.GetProperty("selectionSource").GetString());
        Assert.True(selection.GetProperty("manualOverridePauseUntilUtc").GetDateTimeOffset() > app.Clock.GetUtcNow());
        var refreshed = await app.JsonAsync(HttpMethod.Get, routing + "/groups", op);
        Assert.Equal("Tokyo 01", refreshed[0].GetProperty("selectedProxy").GetString());

        var restores = app.Engine.Restores;
        await app.JsonAsync(HttpMethod.Post, "/v1/network/guard/unseal", op);
        Assert.Equal(restores + 1, app.Engine.Restores);
    }

    [Fact]
    public async Task ControlIssueAndHttpsRevocationAdvanceTheOnDiskRootAnchorInChainOrder()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var initial = Assert.IsType<SwitchBoard.Root.Anchors.AuditTipAnchor>(app.ReadTip());
        var token = await app.IssueAsync(Observe);
        var issued = Assert.IsType<SwitchBoard.Root.Anchors.AuditTipAnchor>(app.ReadTip());
        Assert.Equal(initial.Sequence + 1, issued.Sequence);
        await app.JsonAsync(HttpMethod.Delete, $"/v1/platform/tokens/{token.Token.Id:D}", admin);
        var revoked = Assert.IsType<SwitchBoard.Root.Anchors.AuditTipAnchor>(app.ReadTip());
        Assert.Equal(issued.Sequence + 1, revoked.Sequence);

        var audit = await app.JsonAsync(HttpMethod.Get, $"/v1/platform/audit?afterSequence={initial.Sequence}", admin);
        var entries = audit.GetProperty("entries");
        Assert.Equal(2, entries.GetArrayLength());
        Assert.Equal("AccessTokenIssued", entries[0].GetProperty("actionKind").GetString());
        Assert.Equal("AccessTokenRevoked", entries[1].GetProperty("actionKind").GetString());
        Assert.Equal(initial.TipSha256Hex, entries[0].GetProperty("previousDigestHex").GetString());
        Assert.Equal(issued.TipSha256Hex, entries[0].GetProperty("entryDigestHex").GetString());
        Assert.Equal(issued.TipSha256Hex, entries[1].GetProperty("previousDigestHex").GetString());
        Assert.Equal(revoked.TipSha256Hex, entries[1].GetProperty("entryDigestHex").GetString());

        var verification = await app.JsonAsync(HttpMethod.Post, "/v1/platform/audit/verify", admin);
        Assert.True(verification.GetProperty("chainValid").GetBoolean());
        Assert.True(verification.GetProperty("anchorAvailable").GetBoolean());
        Assert.True(verification.GetProperty("anchorMatched").GetBoolean());
        Assert.Equal(revoked.Sequence, verification.GetProperty("verifiedEntryCount").GetInt64());
        Assert.Equal(revoked.TipSha256Hex, verification.GetProperty("tipDigestHex").GetString());
    }
}

// Everything below Root's coordinator is synthetic. No child, tunnel, system proxy or DNS setting is created.
internal sealed class TestEngine : IRootRuntimeServices, IRootEngineController
{
    private long _generation;
    private string _selected = "Singapore 01";
    private string _globalSelected = "Work";
    private bool _changed;
    public bool ReadBackAfterSelect { get; private set; }
    public string GlobalSelected => _globalSelected;
    public IReadOnlyList<string>? GlobalMembersOverride { get; set; }
    public bool HideGlobalSelector { get; set; }
    public int GlobalSelectCalls { get; private set; }
    public int Restores { get; private set; }
    public int Observations { get; private set; }
    public string? LastInstalledSplitInterface { get; private set; }
    public int LastInstalledSplitRouteCount { get; private set; }
    public IRootEngineController Controller => this;
    public event Action<long, int>? EngineProcessExited;

    public void SetGlobalSelected(string target) => _globalSelected = target;

    public ValueTask<Result<IReadOnlyList<ProxyGroupSnapshot>>> GetProxyGroupSnapshotsAsync(CancellationToken cancellationToken)
    {
        Observations++;
        ReadBackAfterSelect = _changed;
        List<ProxyGroupSnapshot> groups = [new("Work", "Selector", _selected, ["Tokyo 01", "Singapore 01"])];
        if (!HideGlobalSelector)
        {
            groups.Add(new("GLOBAL", "Selector", _globalSelected, GlobalMembersOverride ?? ["Work", "Tokyo 01", "Singapore 01"]));
        }

        return ValueTask.FromResult<Result<IReadOnlyList<ProxyGroupSnapshot>>>(groups);
    }

    public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName, CancellationToken cancellationToken)
    {
        if (groupName == "GLOBAL" && proxyName is ("Work" or "Tokyo 01" or "Singapore 01"))
        {
            _globalSelected = proxyName;
            GlobalSelectCalls++;
            _changed = true;
            return ValueTask.FromResult(UnitResult.Success());
        }

        if (groupName != "Work" || proxyName is not ("Tokyo 01" or "Singapore 01"))
            throw new InvalidOperationException();
        _selected = proxyName;
        _changed = true;
        return ValueTask.FromResult(UnitResult.Success());
    }

    public Result<EngineExecutable> ResolveEngineExecutable() => new EngineExecutable("/fixture/engine", new string('a', 64));
    public Result<string> VerifyEngineBinary(EngineExecutable engine) => engine.Sha256Hex;
    public ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default) =>
        ValueTask.FromResult(UnitResult.Success());
    public Result<string?> ResolveVerifiedEngineDigestForGeodata() => Result.Success<string?>(null);
    public ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(SwitchBoard.Network.Contracts.Configuration.GeodataKind kind,
        ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct) => ValueTask.FromResult(Result.Success<string?>(null));
    public ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
        string expectedProviderRootPath, string geodataDir, CancellationToken ct) => ValueTask.FromResult(UnitResult.Success());
    public ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default)
    {
        _generation = generation;
        return ValueTask.FromResult<Result<int>>(1234);
    }

    public UnitResult SendSigTerm(int pid)
    {
        EngineProcessExited?.Invoke(_generation, 0);
        return UnitResult.Success();
    }

    public ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult<Result<string>>("1.19.0");

    public Result<SystemProxyRestoreReport> RestoreSystemProxy()
    {
        Restores++;
        return new SystemProxyRestoreReport(0, [], []);
    }

    public UnitResult SendSigKill(int pid) => throw new NotSupportedException();
    public UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation) =>
        throw new NotSupportedException();
    public ValueTask<UnitResult> HotReloadActiveConfigAsync(string expectedActiveConfigPath, CancellationToken cancellationToken) =>
        ValueTask.FromResult(UnitResult.Success());
    public ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(CancellationToken cancellationToken) =>
        throw new NotSupportedException();
    public ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout,
        CancellationToken cancellationToken) => throw new NotSupportedException();

    public ValueTask<Result<string?>> GetTunnelDeviceAsync(CancellationToken cancellationToken) =>
        ValueTask.FromResult(Result.Success<string?>("utun43"));
    public UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address) =>
        string.Equals(engineInterfaceName, guardInterfaceName, StringComparison.Ordinal)
            ? new SecurityViolationError("Engine interface collides with guard tunnel.")
            : UnitResult.Success();
    public UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort) => UnitResult.Success();
    public Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName) =>
        new PrimaryGateways("192.0.2.1", "2001:db8::1");

    public Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped) =>
        new Tunnel(this);
    public Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4) => new Dns();

    private sealed class Dns : ISessionDnsHandle
    {
        public string Key => "fixture";
        public void UpdateTarget(string dnsTargetIpv4) { }
        public void Dispose() { }
    }

    private sealed class Tunnel(TestEngine owner) : IGuardTunnelHandle
    {
        public string InterfaceName => "utun42";
        public uint InterfaceIndex => 42;
        public long DroppedPacketCount => 0;
        public bool IsDraining { get; private set; } = true;
        public void Dispose() => IsDraining = false;
        public void UpdateGuardRoutes(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes) { }
        public void InstallEngineSplitRoutes(string engineInterfaceName, IReadOnlyList<RoutePrefix> engineRoutes,
            IReadOnlyList<RoutePrefix> excludeRoutes, string? primaryIpv4Gateway, string? primaryIpv6Gateway,
            ushort primaryIpv4InterfaceIndex = 0, ushort primaryIpv6InterfaceIndex = 0)
        {
            owner.LastInstalledSplitInterface = engineInterfaceName;
            owner.LastInstalledSplitRouteCount = engineRoutes.Count;
        }
        public bool VerifyEngineSplitRoutes() => owner.LastInstalledSplitInterface is not null;
        public void RemoveEngineSplitRoutes() { }
    }
}
