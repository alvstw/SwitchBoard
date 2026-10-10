using System.Text;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

namespace SwitchBoard.Installer;

/// <summary>What one run of the installer works with: its settings, the machine, and what it has learned so far.</summary>
public sealed class InstallContext(
    InstallSettings settings,
    ISystem system,
    IEngineController controller,
    TextWriter output,
    TimeProvider timeProvider,
    IReleaseSource? release = null)
{
    private IReadOnlyList<RunningEngine>? _runningEngines;

    public InstallSettings Settings { get; } = settings;

    public Layout Layout { get; } = new(settings);

    public ISystem System { get; } = system;

    public IEngineController Controller { get; } = controller;

    public TextWriter Output { get; } = output;

    public TimeProvider Time { get; } = timeProvider;

    /// <summary>What closing the controller found in the adopted configuration. Held in memory only: it can contain the old secret.</summary>
    public ControllerLockdownResult? Lockdown { get; set; }

    /// <summary>The name of the directory the adopted engine binary was installed into.</summary>
    public string? EngineVersionName { get; set; }

    public string? EngineSha256 { get; set; }

    /// <summary>The release being installed: the folder this installer is in, unless another was named.</summary>
    public IReleaseSource Release { get; } = release ?? new DirectoryReleaseSource(system, settings.BundleDirectory);

    /// <summary>The release's manifest, or null when it has none.</summary>
    public ReleaseManifest? Manifest => Release.Manifest;

    /// <summary>Engines that are running now and were not started by SwitchBoard's own job.</summary>
    public IReadOnlyList<RunningEngine> RunningEngines =>
        _runningEngines ??= RunningEngine.Discover(System, System.Locate(Layout.EngineBinary));

    /// <summary>The engine binary to adopt: the one named in the settings, else the one that is running.</summary>
    public string? EngineBinarySource =>
        Settings.EngineBinary ?? (RunningEngines.Count == 1 ? RunningEngines[0].ResolveProgram(System) : null);

    /// <summary>The engine home to adopt: the one named in the settings, else the running engine's.</summary>
    public string? EngineHomeSource =>
        Settings.EngineHome ?? (RunningEngines.Count == 1 ? RunningEngines[0].Home : null);

    /// <summary>Set when the running engine could not be asked for its settings, so staging goes on without a baseline.</summary>
    public bool BaselineUnavailable { get; set; }

    /// <summary>
    /// The TCP address the adopted configuration used to open: from this run's lockdown, else from the record,
    /// else read back from the adopted file itself.
    /// </summary>
    public string? FormerTcpController =>
        Lockdown?.TcpController
        ?? ReadRecord()?.FormerTcpController
        ?? (System.Stat(Layout.EngineConfig).Kind == PathKind.File
            ? ControllerLockdown.FormerTcpController(Encoding.UTF8.GetString(System.ReadFile(Layout.EngineConfig)))
            : null);

    public InstallRecord? ReadRecord() =>
        System.Stat(Layout.InstallRecord).Kind == PathKind.File ? InstallRecord.Parse(System.ReadFile(Layout.InstallRecord)) : null;

    public void ForgetRunningEngines() => _runningEngines = null;
}
