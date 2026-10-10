using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// A machine to install on that exists only beneath a temporary directory: a release bundle, an engine that was
/// "started by hand" with its home and configuration, a runtime, and the installer's own rehearsal mode for
/// everything it writes. Nothing here reaches the real system, a real engine, or a real configuration.
/// </summary>
internal sealed class Sandbox : IDisposable
{
    public const string OldSecret = "old-secret";
    public const int OldEngineProcess = 87337;

    public const string EngineReport = """{"mixed-port":7890,"allow-lan":true,"mode":"rule","ipv6":false,"interface-name":"en0","tun":{"enable":true,"device":"utun8","stack":"gVisor","dns-hijack":["any:53","tcp://any:53"],"auto-route":true}}""";

    private readonly string _directory = Directory.CreateTempSubdirectory("switchboard-install-").FullName;

    public Sandbox(string version = "1.0.0", string? configuration = null)
    {
        Root = Path.Combine(_directory, "root");
        Bundle = Path.Combine(_directory, "bundle");
        EngineHome = Path.Combine(_directory, "old-engine-home");
        EngineBinary = Path.Combine(_directory, "old-engine-bin", "mihomo");
        DotnetRoot = Path.Combine(_directory, "dotnet");
        Directory.CreateDirectory(Root);

        WriteBundle(version);

        Directory.CreateDirectory(Path.Combine(EngineHome, "ui", "assets"));
        File.WriteAllText(Path.Combine(EngineHome, "config.yaml"), configuration ?? ControllerLockdownTests.Configuration);
        File.WriteAllText(Path.Combine(EngineHome, "cache.db"), "selections-when-staged");
        File.WriteAllText(Path.Combine(EngineHome, "ui", "index.html"), "<html>engine ui</html>");
        File.WriteAllText(Path.Combine(EngineHome, "ui", "assets", "app.js"), "engineUi();");

        // Stands in for the engine binary. It only knows how to check a configuration, and it rejects one that
        // contains a line starting with "reject-me".
        WriteScript(EngineBinary, """
            #!/bin/sh
            [ "$1" = "-t" ] && [ "$2" = "-d" ] && [ -d "$3" ] && [ "$4" = "-f" ] && [ -f "$5" ] || { echo "unexpected arguments: $*"; exit 64; }
            if /usr/bin/grep -q '^reject-me' "$5"; then echo 'level=error msg="proxy 3: missing server"'; exit 1; fi
            echo "configuration file $5 test is successful"
            """);

        WriteScript(Path.Combine(DotnetRoot, "dotnet"), """
            #!/bin/sh
            echo "Microsoft.AspNetCore.App 10.0.12 [/x/shared/Microsoft.AspNetCore.App]"
            echo "Microsoft.NETCore.App 10.0.12 [/x/shared/Microsoft.NETCore.App]"
            """);

        Controller = new FakeEngineController { OldEngine = Report(EngineReport), InstalledEngine = Report(EngineReport) };
        System = new ScriptedSystem(Root)
        {
            // What this machine really shows for an engine started with "sudo mihomo -d .": two sudo processes
            // and the engine itself, known only by its bare name.
            ProcessListing = $"87319 sudo mihomo -d .\n87336 sudo mihomo -d .\n{OldEngineProcess} mihomo -d .\n",
        };
        System.Alive.Add(OldEngineProcess);
        System.WorkingDirectories[OldEngineProcess] = EngineHome;
        System.Executables[OldEngineProcess] = EngineBinary;

        Settings = new InstallSettings { BundleDirectory = Bundle, DotnetRoot = DotnetRoot, SandboxRoot = Root };
    }

    public string Root { get; }

    public string Bundle { get; }

    public string EngineHome { get; }

    public string EngineBinary { get; }

    public string DotnetRoot { get; }

    public InstallSettings Settings { get; set; }

    public ScriptedSystem System { get; }

    public FakeEngineController Controller { get; }

    public StringWriter Output { get; private set; } = new();

    public FixedTime Time { get; } = new(new DateTimeOffset(2026, 10, 10, 12, 0, 0, TimeSpan.Zero));

    public Layout Layout => new(Settings);

    /// <summary>Everything the installer has said since the last run started.</summary>
    public string Said => Output.ToString();

    /// <summary>
    /// A fresh run of the installer, as each command is its own process: it remembers nothing of the last run
    /// except what is on disk.
    /// </summary>
    public InstallContext NewRun()
    {
        Output = new StringWriter();
        System.Reopen();
        return new InstallContext(Settings, System, Controller, Output, Time);
    }

    /// <summary>Where an installed path really is beneath the sandbox.</summary>
    public string Real(string installedPath) => Path.Join(Root, installedPath);

    public string ReadInstalled(string installedPath) => File.ReadAllText(Real(installedPath));

    public InstallRecord Record() => InstallRecord.Parse(File.ReadAllBytes(Real(Layout.InstallRecord)))!;

    public void WriteBundle(string version)
    {
        if (Directory.Exists(Bundle))
        {
            Directory.Delete(Bundle, recursive: true);
        }

        foreach (var (path, content) in new[]
        {
            (Layout.DaemonProgram, $"daemon {version}"),
            ("daemon/appsettings.json", "{}"),
            ("daemon/libe_sqlite3.dylib", "native"),
            (Layout.CliProgram, $"cli {version}"),
            (Layout.WebProgram, $"web {version}"),
            ("dashboard/index.html", $"<html>dashboard {version}</html>"),
            ("dashboard/assets/index-abc123.js", "dashboard();"),
            (Layout.InstallerProgram, $"installer {version}"),
            ("README.md", $"# SwitchBoard {version}"),
            ("INSTALL.md", "# Installing"),
        })
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(Bundle, path))!);
            File.WriteAllText(Path.Combine(Bundle, path), content);
        }

        File.WriteAllBytes(
            Path.Combine(Bundle, ReleaseManifest.FileName),
            ReleaseManifest.Describe(version, Bundle, IsExecutable).ToJson());
    }

    /// <summary>The release's programs and native libraries, which are installed so that they can be run.</summary>
    public static bool IsExecutable(string path) =>
        path is Layout.InstallerProgram or Layout.DaemonProgram or Layout.CliProgram or Layout.WebProgram || path.EndsWith(".dylib", StringComparison.Ordinal);

    /// <summary>Every file beneath the sandbox root, as installed paths.</summary>
    public IReadOnlyList<string> InstalledFiles() =>
        [.. Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories).Select(file => file[Root.Length..]).Order(StringComparer.Ordinal)];

    public static JsonElement Report(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static void WriteScript(string path, string script)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, script + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }
}

internal sealed class FixedTime(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>
/// The installer's own rehearsal mode for everything on disk, with the parts a rehearsal cannot have (accounts,
/// processes, launchd) scripted by the test and written down in <see cref="Actions"/> in the order they happened.
/// </summary>
internal sealed class ScriptedSystem(string sandboxRoot) : ISystem
{
    private MacSystem _disk = new(sandboxRoot);

    public List<string> Actions { get; } = [];

    public HashSet<string> Accounts { get; } = [];

    public HashSet<string> LoadedJobs { get; } = [];

    public HashSet<string> RefusedJobs { get; } = [];

    public HashSet<int> Alive { get; } = [];

    public Dictionary<int, string> WorkingDirectories { get; } = [];

    public Dictionary<int, string> Executables { get; } = [];

    public string ProcessListing { get; set; } = string.Empty;

    /// <summary>Whether a process asked to stop does.</summary>
    public bool ProcessesObey { get; set; } = true;

    /// <summary>What the real machine would say about a path, for the checks a rehearsal skips.</summary>
    public Dictionary<string, PathInfo> RealPaths { get; } = [];

    public bool IsPrivileged { get; set; }

    public void Reopen() => _disk = new MacSystem(sandboxRoot);

    public PathInfo Stat(string path) => RealPaths.TryGetValue(path, out var info) ? info : _disk.Stat(path);

    public IReadOnlyList<string> ListDirectory(string path) => _disk.ListDirectory(path);

    public byte[] ReadFile(string path) => _disk.ReadFile(path);

    public void CreateDirectory(string path, string owner, string group, int mode) => _disk.CreateDirectory(path, owner, group, mode);

    public void WriteFile(string path, byte[] content, string owner, string group, int mode) => _disk.WriteFile(path, content, owner, group, mode);

    public void ReplaceLink(string path, string target) => _disk.ReplaceLink(path, target);

    public void Move(string from, string to) => _disk.Move(from, to);

    public void Delete(string path) => _disk.Delete(path);

    public bool SourceExists(string path) => _disk.SourceExists(path);

    public byte[] ReadSourceFile(string path) => _disk.ReadSourceFile(path);

    public IReadOnlyList<string> ListSourceFiles(string directory) => _disk.ListSourceFiles(directory);

    public string Locate(string path) => _disk.Locate(path);

    public bool GroupExists(string name) => Accounts.Contains("group:" + name);

    public bool UserExists(string name) => Accounts.Contains("user:" + name);

    private int _nextRoleId = 333;

    public int NextFreeRoleId() => _nextRoleId++;

    public void CreateGroup(string name, int id)
    {
        Actions.Add($"create group {name} {id}");
        Accounts.Add("group:" + name);
    }

    public void CreateRoleAccount(string name, int id)
    {
        Actions.Add($"create role account {name} {id}");
        Accounts.Add("user:" + name);
    }

    public void DeleteAccountAndGroup(string name)
    {
        Actions.Add($"delete account and group {name}");
        Accounts.Remove("group:" + name);
        Accounts.Remove("user:" + name);
    }

    public bool JobIsLoaded(string label) => LoadedJobs.Contains(label);

    public CommandResult BootstrapJob(string plistPath)
    {
        var label = Path.GetFileNameWithoutExtension(plistPath);
        if (RefusedJobs.Contains(label))
        {
            Actions.Add($"bootstrap {label} (refused)");
            return new CommandResult(5, string.Empty, "Bootstrap failed: 5: Input/output error");
        }

        Actions.Add($"bootstrap {label}");
        LoadedJobs.Add(label);
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public CommandResult BootOutJob(string label)
    {
        Actions.Add($"bootout {label}");
        LoadedJobs.Remove(label);
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public CommandResult RestartJob(string label)
    {
        Actions.Add($"restart {label}");
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public bool ProcessIsRunning(int processId) => Alive.Contains(processId);

    public void Terminate(int processId)
    {
        Actions.Add($"terminate {processId}");
        if (ProcessesObey)
        {
            Alive.Remove(processId);
        }
    }

    public void StartDetached(string program, string workingDirectory, IReadOnlyList<string> arguments) =>
        Actions.Add($"start {program} {string.Join(' ', arguments)} in {workingDirectory}");

    // The scripted listing holds whole command lines. The system is asked for them in two ways: every process
    // with its program alone, or one process with its whole command line.
    private string Processes(string[] arguments)
    {
        var lines = ProcessListing.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => (Id: line[..line.IndexOf(' ', StringComparison.Ordinal)], Command: line[(line.IndexOf(' ', StringComparison.Ordinal) + 1)..].Trim()));

        return Array.IndexOf(arguments, "-p") is var flag and >= 0
            ? string.Concat(lines.Where(line => line.Id == arguments[flag + 1]).Select(line => line.Command + "\n"))
            : string.Concat(lines.Select(line => $"{line.Id} {ProcessTable.ProgramOf(line.Command)}\n"));
    }

    public CommandResult Run(string program, params string[] arguments)
    {
        switch (program)
        {
            case "/bin/ps":
                return new CommandResult(0, Processes(arguments), string.Empty);

            case "/usr/sbin/lsof":
                var processId = int.Parse(arguments[2], global::System.Globalization.CultureInfo.InvariantCulture);
                var answers = arguments[4] == "cwd" ? WorkingDirectories : Executables;
                return answers.TryGetValue(processId, out var path)
                    ? new CommandResult(0, $"p{processId}\nf{arguments[4]}\nn{path}\nftxt\nn/usr/lib/dyld\n", string.Empty)
                    : new CommandResult(1, string.Empty, string.Empty);

            default:
                // The stand-ins for the engine binary and the runtime, which really are run.
                return _disk.Run(program, arguments);
        }
    }
}

internal static class ProcessTable
{
    /// <summary>Where the program ends in a scripted command line: before its first option, or at the end.</summary>
    public static string ProgramOf(string command)
    {
        var option = command.IndexOf(" -", StringComparison.Ordinal);
        return option < 0 ? command : command[..option];
    }
}

internal sealed class FakeEngineController : IEngineController
{
    /// <summary>What the engine that was started by hand reports on its TCP controller; null when it does not answer.</summary>
    public JsonElement? OldEngine { get; set; }

    /// <summary>What the installed engine reports on its socket; null when it does not answer.</summary>
    public JsonElement? InstalledEngine { get; set; }

    public ControllerAnswer FormerAddress { get; set; } = ControllerAnswer.None;

    public bool DaemonIsHealthy { get; set; } = true;

    public bool ProxyPortIsOpen { get; set; } = true;

    public bool DashboardIsServed { get; set; } = true;

    public List<string> Asked { get; } = [];

    public Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken)
    {
        Asked.Add($"configs at {address} with {(secret is null ? "no secret" : "secret " + secret)}");
        return Task.FromResult(OldEngine);
    }

    public Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken)
    {
        Asked.Add($"configs on {socketPath}");
        return Task.FromResult(InstalledEngine);
    }

    public Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken)
    {
        Asked.Add($"probe {address}");
        return Task.FromResult(FormerAddress);
    }

    public Task<bool> DaemonIsHealthyAsync(int port, CancellationToken cancellationToken)
    {
        Asked.Add($"health {port}");
        return Task.FromResult(DaemonIsHealthy);
    }

    public Task<bool> DashboardIsServedAsync(int port, CancellationToken cancellationToken)
    {
        Asked.Add($"dashboard {port}");
        return Task.FromResult(DashboardIsServed);
    }

    public Task<bool> AcceptsConnectionsAsync(int port, CancellationToken cancellationToken)
    {
        Asked.Add($"connect {port}");
        return Task.FromResult(ProxyPortIsOpen);
    }
}
