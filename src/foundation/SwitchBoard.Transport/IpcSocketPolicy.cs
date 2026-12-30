using System.Collections.Frozen;

namespace SwitchBoard.Transport;

/// <summary>
/// Per-socket bounding limits and explicit command allowlists.
/// </summary>
// SECURITY INVARIANT: INV-IPC-BOUNDED
// Length-prefixed frames enforce hard byte caps (1 MiB daemon/control, 4 KiB local),
// strict ProtocolVersion == 1, connection limits, deadlines, and per-socket command allowlists.
public static class IpcSocketPolicy
{
    public const int ProtocolVersion = 1;
    public const int FrameHeaderBytes = 4;
    public const int MaxRequestIdLength = 128;

    public const int RootDaemonMaxFrameBytes = 1_048_576;
    public const int DaemonControlMaxFrameBytes = 1_048_576;
    public const int RootLocalMaxFrameBytes = 4_096;

    public const int RootDaemonMaxConnections = 16;
    public const int RootLocalMaxConnections = 8;
    public const int DaemonControlMaxConnections = 32;

    public static readonly TimeSpan DefaultIoDeadline = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan AssetIoDeadline = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan ConfigApplyDeadline = TimeSpan.FromSeconds(60);

    // SECURITY INVARIANT: INV-ROOT-CONTROLLER-ISOLATED & INV-ROOT-ANCHORS & INV-NO-PRIV-DOWNLOADS & INV-GUARD-SELFHEAL
    // Daemon may advance the monotonic audit tip, install Daemon-materialized geodata/provider files,
    // invoke the 4 Root-mediated controller operations, and invoke closing commands (GuardUnseal, SystemProxyRestore);
    // Daemon may NEVER approve baseline digests or write guard/SystemProxy state outside verified committed revisions.
    private static readonly FrozenSet<IpcCommandKind> RootDaemonAllowed = FrozenSet.ToFrozenSet(
    [
        IpcCommandKind.RootGetStatus,
        IpcCommandKind.EngineStart,
        IpcCommandKind.EngineStop,
        IpcCommandKind.EngineReload,
        IpcCommandKind.EngineRestart,
        IpcCommandKind.ConfigSubmitRevision,
        IpcCommandKind.ConfigRollback,
        IpcCommandKind.GeodataInstallStaged,
        IpcCommandKind.GeodataGetStatus,
        IpcCommandKind.ProviderInstallStaged,
        IpcCommandKind.GuardUnseal,
        IpcCommandKind.SystemProxyRestore,
        IpcCommandKind.AnchorAdvanceAuditTip,
        IpcCommandKind.AnchorReadAuditTip,
        IpcCommandKind.AnchorReadBaselineDigest,
        IpcCommandKind.EngineControllerGetVersion,
        IpcCommandKind.EngineControllerListProxies,
        IpcCommandKind.EngineControllerSelectProxy,
        IpcCommandKind.EngineControllerTestDelay,
    ]);

    // SECURITY INVARIANT: INV-ROOT-ANCHORS & INV-GUARD-SELFHEAL
    // Baseline anchor approval and emergency unseal live exclusively on the operator-authenticated local.sock.
    private static readonly FrozenSet<IpcCommandKind> RootLocalAllowed = FrozenSet.ToFrozenSet(
    [
        IpcCommandKind.RootGetStatus,
        IpcCommandKind.GuardUnseal,
        IpcCommandKind.EngineRestart,
        IpcCommandKind.EngineStop,
        IpcCommandKind.ConfigRollback,
        IpcCommandKind.AnchorApproveBaselineDigest,
    ]);

    private static readonly FrozenSet<IpcCommandKind> DaemonControlAllowed = FrozenSet.ToFrozenSet(
    [
        IpcCommandKind.HealthGet,
        IpcCommandKind.EngineGetStatus,
        IpcCommandKind.EngineStart,
        IpcCommandKind.EngineStop,
        IpcCommandKind.EngineReload,
        IpcCommandKind.EngineRestart,
        IpcCommandKind.ConfigGet,
        IpcCommandKind.ConfigValidate,
        IpcCommandKind.ConfigApply,
        IpcCommandKind.ConfigImport,
        IpcCommandKind.ConfigExport,
        IpcCommandKind.ConfigListRevisions,
        IpcCommandKind.ConfigRollback,
        IpcCommandKind.GeodataGetStatus,
        IpcCommandKind.GeodataFetch,
        IpcCommandKind.GeodataImport,
        IpcCommandKind.RoutingListGroups,
        IpcCommandKind.RoutingSelectProxy,
        IpcCommandKind.RoutingGetGlobal,
        IpcCommandKind.RoutingSelectGlobal,
        IpcCommandKind.RecoveryGetStatus,
        IpcCommandKind.RecoverySetMode,
        IpcCommandKind.RecoveryResetCircuit,
        IpcCommandKind.GuardGetStatus,
        IpcCommandKind.GuardUnseal,
        IpcCommandKind.RoutesGet,
        IpcCommandKind.LeakAuditRun,
        IpcCommandKind.MachinePostureGet,
        IpcCommandKind.MachinePostureScan,
        IpcCommandKind.MachineTamperingGet,
        IpcCommandKind.MachineTamperingScan,
        IpcCommandKind.MachineTamperingApprove,
        IpcCommandKind.AccessTokenList,
        IpcCommandKind.AccessTokenIssue,
        IpcCommandKind.AccessTokenRevoke,
        IpcCommandKind.AuditQuery,
        IpcCommandKind.AuditVerify,
        IpcCommandKind.UiIssueLoginNonce,
        IpcCommandKind.ProviderGetStatus,
        IpcCommandKind.ProviderSync,
        IpcCommandKind.UpdateGetStatus,
        IpcCommandKind.UpdateCheck,
        IpcCommandKind.ConfigImportApply,
        IpcCommandKind.PlatformPreferencesGet,
        IpcCommandKind.PlatformPreferencesUpdate,
    ]);

    public static int MaxFrameBytes(IpcSocketKind socket) => socket switch
    {
        IpcSocketKind.RootDaemon => RootDaemonMaxFrameBytes,
        IpcSocketKind.RootLocal => RootLocalMaxFrameBytes,
        IpcSocketKind.DaemonControl => DaemonControlMaxFrameBytes,
        _ => throw new ArgumentOutOfRangeException(nameof(socket), socket, "Unknown IPC socket kind."),
    };

    public static int MaxConcurrentConnections(IpcSocketKind socket) => socket switch
    {
        IpcSocketKind.RootDaemon => RootDaemonMaxConnections,
        IpcSocketKind.RootLocal => RootLocalMaxConnections,
        IpcSocketKind.DaemonControl => DaemonControlMaxConnections,
        _ => throw new ArgumentOutOfRangeException(nameof(socket), socket, "Unknown IPC socket kind."),
    };

    public static TimeSpan DeadlineFor(IpcCommandKind command) => command switch
    {
        IpcCommandKind.ConfigSubmitRevision or IpcCommandKind.ConfigApply or IpcCommandKind.ConfigImportApply
            or IpcCommandKind.ConfigRollback => ConfigApplyDeadline,
        IpcCommandKind.GeodataFetch or IpcCommandKind.GeodataInstallStaged or IpcCommandKind.ProviderSync
            or IpcCommandKind.ProviderInstallStaged or IpcCommandKind.UpdateCheck => AssetIoDeadline,
        _ => DefaultIoDeadline,
    };

    public static IReadOnlySet<IpcCommandKind> AllowedCommands(IpcSocketKind socket) => socket switch
    {
        IpcSocketKind.RootDaemon => RootDaemonAllowed,
        IpcSocketKind.RootLocal => RootLocalAllowed,
        IpcSocketKind.DaemonControl => DaemonControlAllowed,
        _ => throw new ArgumentOutOfRangeException(nameof(socket), socket, "Unknown IPC socket kind."),
    };

    public static bool IsAllowed(IpcSocketKind socket, IpcCommandKind command) =>
        Enum.IsDefined(socket)
        && Enum.IsDefined(command)
        && AllowedCommands(socket).Contains(command);
}
