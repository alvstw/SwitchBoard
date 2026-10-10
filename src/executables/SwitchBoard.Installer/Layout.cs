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

    public string DataDirectory => Path.Combine(Prefix, "data");

    public string StateDirectory => Path.Combine(Prefix, "state");

    public string InstallRecord => Path.Combine(StateDirectory, "install.json");

    public string Baseline => Path.Combine(StateDirectory, "baseline.json");

    public string LogDirectory => settings.LogDirectory;

    public string EngineLog => Path.Combine(LogDirectory, "engine.log");

    public string DaemonLog => Path.Combine(LogDirectory, "daemon.log");

    public string WebLog => Path.Combine(LogDirectory, "web.log");

    public string WebLabel => settings.LabelPrefix + ".web";

    public string WebPlist => Path.Combine(settings.LaunchDaemonsDirectory, WebLabel + ".plist");

    public string EngineLabel => settings.LabelPrefix + ".engine";

    public string DaemonLabel => settings.LabelPrefix + ".daemon";

    public string EnginePlist => Path.Combine(settings.LaunchDaemonsDirectory, EngineLabel + ".plist");

    public string DaemonPlist => Path.Combine(settings.LaunchDaemonsDirectory, DaemonLabel + ".plist");

    public string Wrapper => settings.WrapperPath;

    public string Dotnet => Path.Combine(settings.DotnetRoot, "dotnet");

    public string ReleaseDirectory(string version) => Path.Combine(Releases, version);

    public string EngineVersionDirectory(string name) => Path.Combine(EngineVersions, name);
}
