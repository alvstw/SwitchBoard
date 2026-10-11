using SwitchBoard.Transport;

namespace SwitchBoard.Installer;

/// <summary>Where each installed thing lives, derived from the settings. See local/design/installation.md.</summary>
public sealed class Layout(InstallSettings settings)
{
    public const string Root = "root";
    public const string Wheel = "wheel";
    public const string Admin = "admin";
    public const string EngineBinaryName = "mihomo";
    public const string EngineConfigName = "config.yaml";

    // The programs of a release, each a single executable, by their place in it. The installer is the fourth
    // and is not installed; the dashboard, the fifth part, is the files the web gateway serves.
    public const string InstallerProgram = "installer/switchboard-install";
    public const string DaemonProgram = "daemon/SwitchBoard.Daemon";
    public const string CliProgram = "cli/switchboard";
    public const string WebProgram = "web/SwitchBoard.WebGateway";

    /// <summary>The word by which an account lets itself trust the dashboard's certificate. A person runs it, never the installer.</summary>
    public const string TrustWord = "switchboard platform dashboard trust";

    /// <summary>The word by which an account takes that trust away again.</summary>
    public const string UntrustWord = "switchboard platform dashboard untrust";

    /// <summary>
    /// The oldest release an installation can be upgraded from in place. Every release since has to stay
    /// upgradable. Anything older is removed with its own installer first. Raising this is the owner's decision.
    /// </summary>
    public const string OldestUpgradable = "0.2.1";

    public string Prefix => settings.Prefix;

    public string Releases => Path.Combine(Prefix, "releases");

    public string CurrentRelease => Path.Combine(Prefix, "current");

    public string EngineVersions => Path.Combine(Prefix, "engine", "versions");

    public string CurrentEngine => Path.Combine(Prefix, "engine", "current");

    public string EngineBinary => Path.Combine(CurrentEngine, EngineBinaryName);

    public string ConfigDirectory => Path.Combine(Prefix, "config");

    public string EngineConfigDirectory => Path.Combine(ConfigDirectory, "engine");

    public string EngineConfig => Path.Combine(EngineConfigDirectory, EngineConfigName);

    public string EngineHome => Path.Combine(Prefix, "engine-home");

    public string RunDirectory => Path.Combine(Prefix, "run");

    /// <summary>Holds the controller socket. Root writes it; the service account may only enter it.</summary>
    public string EngineRunDirectory => Path.Combine(RunDirectory, "engine");

    public string EngineSocket => Path.Combine(EngineRunDirectory, "mihomo.sock");

    /// <summary>
    /// Where each serving program keeps what it needs only while it runs. Root writes it; the program's own
    /// group may only enter it.
    /// </summary>
    public string DaemonRunDirectory => Path.Combine(RunDirectory, "daemon");

    /// <summary>
    /// The directory the Mac keeps the daemon's served key in while the daemon runs. The daemon empties it at
    /// every start, and takes it only under this name: <see cref="ServingKeyScratch.DirectoryName"/>.
    /// </summary>
    public string DaemonKeyScratch => Path.Combine(DaemonRunDirectory, ServingKeyScratch.DirectoryName);

    public string WebRunDirectory => Path.Combine(RunDirectory, "web");

    /// <summary>The same for the web gateway.</summary>
    public string WebKeyScratch => Path.Combine(WebRunDirectory, ServingKeyScratch.DirectoryName);

    /// <summary>
    /// The two identities, made on this Mac by the installer: a certificate anyone may read, because it is
    /// what a client binds to, and a key in a directory that only its program's group can enter.
    /// </summary>
    public string IdentityDirectory => Path.Combine(Prefix, "identity");

    public string DaemonCertificate => Path.Combine(IdentityDirectory, "daemon.crt");

    public string DaemonKeyDirectory => Path.Combine(IdentityDirectory, "daemon");

    public string DaemonKey => Path.Combine(DaemonKeyDirectory, "daemon.key");

    public string DashboardCertificate => Path.Combine(IdentityDirectory, "dashboard.crt");

    public string DashboardKeyDirectory => Path.Combine(IdentityDirectory, "web");

    public string DashboardKey => Path.Combine(DashboardKeyDirectory, "dashboard.key");

    /// <summary>
    /// The dashboard's certificate that was last replaced, and no older one. It is kept so that an account
    /// that trusted it can still find it to take that trust away. Its key is never kept.
    /// </summary>
    public string PreviousDashboardCertificate => Path.Combine(IdentityDirectory, "dashboard.previous.crt");

    /// <summary>Where the dashboard is opened. The name is SwitchBoard's own, and the certificate's only one.</summary>
    public string DashboardAddress => $"https://{CertificateScope.DashboardName}:{settings.WebPort}";

    public string DataDirectory => Path.Combine(Prefix, "data");

    /// <summary>
    /// The names the store had in earlier releases. This release keeps its store under another name, which the
    /// daemon gives it; the installer knows only the names that are no longer anybody's.
    /// </summary>
    public static readonly IReadOnlyList<string> FormerStoreNames = ["switchboard.db"];

    /// <summary>A former store's file and the files SQLite keeps beside one, whether or not they are there.</summary>
    public IReadOnlyList<string> FormerStoreFiles =>
        [.. from name in FormerStoreNames from beside in new[] { string.Empty, "-wal", "-shm", "-journal" } select Path.Combine(DataDirectory, name + beside)];

    public string StateDirectory => Path.Combine(Prefix, "state");

    public string InstallRecord => Path.Combine(StateDirectory, "install.json");

    public string Baseline => Path.Combine(StateDirectory, "baseline.json");

    /// <summary>
    /// What the release before was started with: its job definitions and its command, kept so that 'rollback'
    /// puts back the release together with what starts it.
    /// </summary>
    public string KeptDefinitions => Path.Combine(StateDirectory, "definitions");

    public string LogDirectory => settings.LogDirectory;

    public string EngineLog => Path.Combine(LogDirectory, "engine.log");

    public string DaemonLog => Path.Combine(LogDirectory, "daemon.log");

    public string WebLog => Path.Combine(LogDirectory, "web.log");

    /// <summary>
    /// Where the daemon rolls and caps a log of its own. What launchd writes beside it, <see cref="DaemonLog"/>,
    /// is only what the program says before it can log.
    /// </summary>
    public string DaemonLogDirectory => Path.Combine(LogDirectory, "daemon");

    /// <summary>The same for the web gateway.</summary>
    public string WebLogDirectory => Path.Combine(LogDirectory, "web");

    public string WebLabel => settings.LabelPrefix + ".web";

    public string WebPlist => Path.Combine(settings.LaunchDaemonsDirectory, WebLabel + ".plist");

    public string EngineLabel => settings.LabelPrefix + ".engine";

    public string DaemonLabel => settings.LabelPrefix + ".daemon";

    public string EnginePlist => Path.Combine(settings.LaunchDaemonsDirectory, EngineLabel + ".plist");

    public string DaemonPlist => Path.Combine(settings.LaunchDaemonsDirectory, DaemonLabel + ".plist");

    public string Wrapper => settings.WrapperPath;

    public string ReleaseDirectory(string version) => Path.Combine(Releases, version);

    public string EngineVersionDirectory(string name) => Path.Combine(EngineVersions, name);

    public string KeptDefinitionsOf(string version) => Path.Combine(KeptDefinitions, version);
}
