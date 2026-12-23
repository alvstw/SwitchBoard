using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Mihomo.Control;
using SwitchBoard.Root.MacOS.Dns;
using SwitchBoard.Root.MacOS.Network;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Root.MacOS.SystemProxy;

namespace SwitchBoard.Root.Runtime;

public interface IRootRuntimeServices
{
    Result<IGuardTunnelHandle> OpenGuardTunnel(bool blockIpv6, IReadOnlyList<RoutePrefix> guardRoutes, Action<long> onDropped);
    UnitResult VerifyEngineTunnelInterface(string engineInterfaceName, string guardInterfaceName, string expectedIpv4Address);
    UnitResult VerifyEngineProxyListeners(int enginePid, int? httpPort, int? socksPort);
    Result<PrimaryGateways> ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName);
    Result<ISessionDnsHandle> OpenSessionDns(string dnsTargetIpv4);
    UnitResult ApplySystemProxy(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts, long generation);
    Result<SystemProxyRestoreReport> RestoreSystemProxy();
    Result<EngineExecutable> ResolveEngineExecutable();
    Result<string> VerifyEngineBinary(EngineExecutable engine);
    ValueTask<UnitResult> ValidateConfigOfflineAsync(EngineExecutable engine, string stagedConfigPath,
        string expectedProviderRootPath, string geodataDir, CancellationToken ct);
    Result<string?> ResolveVerifiedEngineDigestForGeodata();
    ValueTask<Result<string?>> ValidateStagedGeodataOfflineAsync(GeodataKind kind, ReadOnlyMemory<byte> verifiedBytes, CancellationToken ct);
    ValueTask<UnitResult> VerifyActiveConfigAssetsAsync(long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default);
    ValueTask<Result<int>> StartEngineProcessAsync(EngineExecutable engine, long generation, long? expectedRevision = null, bool allowPendingTransition = false, CancellationToken ct = default);
    UnitResult SendSigTerm(int pid);
    UnitResult SendSigKill(int pid);
    event Action<long, int>? EngineProcessExited;
    IRootEngineController Controller { get; }
}
