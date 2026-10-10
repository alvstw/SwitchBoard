namespace SwitchBoard.Installer;

/// <summary>
/// Everything an installation is parameterised by. Nothing here names a person's account or assumes where an
/// existing engine keeps its files: those are passed in or discovered.
/// </summary>
public sealed record InstallSettings
{
    /// <summary>Root of everything SwitchBoard installs. Owned by root.</summary>
    public string Prefix { get; init; } = "/Library/Application Support/SwitchBoard";

    public string LaunchDaemonsDirectory { get; init; } = "/Library/LaunchDaemons";

    public string LogDirectory { get; init; } = "/Library/Logs/SwitchBoard";

    public string WrapperPath { get; init; } = "/usr/local/bin/switchboard";

    /// <summary>Prefix of the launchd job labels, as in <c>local.switchboard.engine</c>.</summary>
    public string LabelPrefix { get; init; } = "local.switchboard";

    /// <summary>The role account the daemon runs as. It is created if it does not exist.</summary>
    public string ServiceAccount { get; init; } = "_switchboard";

    /// <summary>
    /// The role account the web gateway runs as. It is a different account from the daemon's on purpose: what a
    /// browser talks to can reach neither the database nor the engine's controller.
    /// </summary>
    public string WebAccount { get; init; } = "_switchboard_web";

    /// <summary>The root-owned .NET installation the daemon and the CLI run on.</summary>
    public string DotnetRoot { get; init; } = "/usr/local/share/dotnet";

    public int ApiPort { get; init; } = 7780;

    /// <summary>Loopback port of the engine UI gateway, which only listens while someone has opened it.</summary>
    public int EngineUiPort { get; init; } = 9090;

    /// <summary>Loopback port of the web gateway, where the dashboard is opened in a browser.</summary>
    public int WebPort { get; init; } = 7781;

    /// <summary>The release folder to install from. By default the one this installer is in.</summary>
    public string BundleDirectory { get; init; } = AppContext.BaseDirectory;

    /// <summary>The engine binary to adopt. Discovered from the running engine when not given.</summary>
    public string? EngineBinary { get; init; }

    /// <summary>The engine's existing home directory to adopt. Discovered from the running engine when not given.</summary>
    public string? EngineHome { get; init; }

    /// <summary>
    /// When set, every path is created beneath this directory and nothing privileged is executed. It exists to
    /// rehearse an installation without touching the system; it can never produce a working one.
    /// </summary>
    public string? SandboxRoot { get; init; }
}
