using SwitchBoard.Release;

namespace SwitchBoard.Installer.Layout;

public sealed class InstallerLayout
{
    public const string RootUser = "root";
    public const string WheelGroup = "wheel";
    public const string ServiceUser = "_switchboard";
    public const string DaemonGroup = ServiceUser;
    public const string OperatorsGroup = "_switchboard_ops";
    public const string DashboardHost = "switchboard.localhost";
    public const int DashboardPort = 7780;

    public InstallerLayout(string rootPrefix = "")
    {
        RootPrefix = rootPrefix.Length == 0 ? "" : Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootPrefix));
        if (RootPrefix == "/")
        {
            throw new ArgumentException("A sandbox must have a private directory.", nameof(rootPrefix));
        }
    }

    public string RootPrefix { get; }
    public string BaseDir => RootPrefix + "/Library/Application Support/SwitchBoard";
    public string ReleasesDir => BaseDir + "/releases";
    public string ReleaseDir(ReleaseVersion version) => $"{ReleasesDir}/{version}";
    public string CurrentLinkPath => BaseDir + "/current";
    public string RunRootDaemonDir => BaseDir + "/run/root-daemon";
    public string RunRootLocalDir => BaseDir + "/run/root-local";
    public string RunDaemonDir => BaseDir + "/run/daemon";
    public string RunEngineDir => BaseDir + "/run/engine";
    public string DaemonSocketPath => RunRootDaemonDir + "/daemon.sock";
    public string LocalSocketPath => RunRootLocalDir + "/local.sock";
    public string ControlSocketPath => RunDaemonDir + "/control.sock";
    public string EngineSocketPath => RunEngineDir + "/mihomo.sock";
    public string DataDir => BaseDir + "/data";
    public string TlsCaDir => BaseDir + "/tls/ca";
    public string TlsPublicDir => BaseDir + "/tls/public";
    public string TlsLeafDir => BaseDir + "/tls/leaf";
    public string CaPemPath => TlsCaDir + "/ca.pem";
    public string PublicCaPemPath => TlsPublicDir + "/ca.pem";
    public string CaKeyPath => TlsCaDir + "/ca.key";
    public string LeafPemPath => TlsLeafDir + "/leaf.pem";
    public string LeafKeyPath => TlsLeafDir + "/leaf.key";
    public string StateDir => BaseDir + "/state";
    public string ReleaseStatePath => StateDir + "/release-state.json";
    public string UpdatePolicyPath => StateDir + "/update-policy.json";
    public string EngineBinaryStatePath => StateDir + "/engine-binary-state.json";
    public string CaTrustRecordPath => StateDir + "/ca-trust-record.json";
    public string SystemProxyJournalPath => StateDir + "/system-proxy-journal.json";
    public string RevisionStatePath => StateDir + "/revision-state.json";
    public string EngineRunStatePath => StateDir + "/engine-run-state.json";
    public string StagingJournalPath => StateDir + "/staging-journal.json";
    public string ReleaseProvenancePath => StateDir + "/release-provenance.json";
    public string AnchorsDir => BaseDir + "/anchors";
    public string EngineDir => BaseDir + "/engine";
    public string EngineRevisionsDir => EngineDir + "/revisions";
    public string EngineGeodataDir => EngineDir + "/geodata";
    public string EngineProvidersDir => EngineDir + "/providers";
    public string ActiveConfigPath => EngineDir + "/active.yaml";
    public string LaunchDaemonsDir => RootPrefix + "/Library/LaunchDaemons";
    public string RootPlistPath => LaunchDaemonsDir + "/com.switchboard.root.plist";
    public string DaemonPlistPath => LaunchDaemonsDir + "/com.switchboard.daemon.plist";
    public string UpdaterPlistPath => LaunchDaemonsDir + "/com.switchboard.updater.plist";
    public string BinDir => RootPrefix + "/usr/local/bin";
    public string BinSymlinkPath => BinDir + "/switchboard";
    public string InstallerSymlinkPath => BinDir + "/switchboard-installer";
}
