namespace SwitchBoard.Root.Layout;

public sealed class RootLayout
{
    public RootLayout(string? sandboxRoot = null)
    {
        RootPrefix = string.IsNullOrEmpty(sandboxRoot) ? "" : Path.TrimEndingDirectorySeparator(Path.GetFullPath(sandboxRoot));
        if (RootPrefix == "/")
        {
            throw new ArgumentException("A sandbox requires a private directory.", nameof(sandboxRoot));
        }
    }

    public string RootPrefix { get; }
    public bool IsSandbox => RootPrefix.Length != 0;
    public string BaseDir => RootPrefix + "/Library/Application Support/SwitchBoard";
    public string ReleasesDir => BaseDir + "/releases";
    public string CurrentLinkPath => BaseDir + "/current";
    public string RunDir => BaseDir + "/run";
    public string RunRootDaemonDir => BaseDir + "/run/root-daemon";
    public string RunRootLocalDir => BaseDir + "/run/root-local";
    public string RunEngineDir => BaseDir + "/run/engine";
    public string DaemonSocketPath => RunRootDaemonDir + "/daemon.sock";
    public string LocalSocketPath => RunRootLocalDir + "/local.sock";
    public string EngineSocketPath => RunEngineDir + "/mihomo.sock";
    public string EngineDir => BaseDir + "/engine";
    public string EngineHomeDir => EngineDir + "/home";
    public string RevisionsDir => EngineDir + "/revisions";
    public string ActiveConfigPath => EngineDir + "/active.yaml";
    public string LkgConfigPath => EngineDir + "/lkg.yaml";
    public string EngineGeodataDir => EngineDir + "/geodata";
    public string EngineProvidersDir => EngineDir + "/providers";
    public string ProxyProvidersDir => EngineProvidersDir + "/proxy";
    public string RuleProvidersDir => EngineProvidersDir + "/rule";
    public string StagingDir => BaseDir + "/data/staging";
    public string StateDir => BaseDir + "/state";
    public string RevisionStatePath => StateDir + "/revision-state.json";
    public string EngineRunStatePath => StateDir + "/engine-run-state.json";
    public string EngineBinaryStatePath => StateDir + "/engine-binary-state.json";
    public string UpdatePolicyPath => StateDir + "/update-policy.json";
    public string SystemProxyJournalPath => StateDir + "/system-proxy-journal.json";
    public string ReleaseStatePath => StateDir + "/release-state.json";
    public string AnchorsDir => BaseDir + "/anchors";
    public string AuditTipPath => AnchorsDir + "/audit-tip.json";
    public string BaselineDigestPath => AnchorsDir + "/baseline-digest.json";
    public string EngineLogPath => IsSandbox ? RootPrefix + "/logs/root-engine.log" : "/Library/Logs/SwitchBoard/root-engine.log";

    public string RevisionDir(long revision) => revision > 0
        ? FormattableString.Invariant($"{RevisionsDir}/rev-{revision}")
        : throw new ArgumentOutOfRangeException(nameof(revision));

    public string RevisionConfigPath(long revision) => RevisionDir(revision) + "/config.yaml";

    public string RevisionSnapshotPath(long revision) => RevisionDir(revision) + "/snapshot.json";

    public string RevisionSnapshotPinPath(long revision) => RevisionDir(revision) + "/snapshot.sha256";

    internal static string PhysicalPath(string path) =>
        path.StartsWith("/var/", StringComparison.Ordinal) || path.StartsWith("/tmp/", StringComparison.Ordinal)
            ? "/private" + path : path;
}
