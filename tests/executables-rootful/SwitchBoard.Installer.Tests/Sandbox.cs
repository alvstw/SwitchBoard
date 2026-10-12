using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Engine;
using SwitchBoard.Installer.Hosting;
using SwitchBoard.Installer.Release;
using SwitchBoard.Output;
using SwitchBoard.Transport;

namespace SwitchBoard.Installer.Tests;

/// <summary>
/// A machine to install on that exists only beneath a temporary directory: a release bundle, an engine that was
/// "started by hand" with its home and configuration, and the installer's own rehearsal mode for
/// everything it writes. Nothing here reaches the real system, a real engine, or a real configuration.
/// </summary>
internal sealed class Sandbox : IDisposable
{
    public const string OldSecret = "old-secret";
    public const int OldEngineProcess = 87337;

    /// <summary>What a file holds that only root may read, and that must never turn up in what is installed.</summary>
    public const string RootsSecret = "only-root-may-read-this";

    public const string EngineReport = """{"mixed-port":7890,"allow-lan":true,"mode":"rule","ipv6":false,"interface-name":"en0","tun":{"enable":true,"device":"utun8","stack":"gVisor","dns-hijack":["any:53","tcp://any:53"],"auto-route":true}}""";

    // Named as it really is. The system's temporary directory is reached through a link, and the installer
    // adopts nothing from a place it would have to follow a link to reach.
    private readonly string _directory = WithoutLinks(Directory.CreateTempSubdirectory("switchboard-install-").FullName);

    public Sandbox(string version = "1.0.0", string? configuration = null)
    {
        Root = Path.Combine(_directory, "root");
        Bundle = Path.Combine(_directory, "bundle");
        EngineHome = Path.Combine(_directory, "old-engine-home");
        EngineBinary = Path.Combine(_directory, "old-engine-bin", "mihomo");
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

        Settings = new InstallSettings { BundleDirectory = Bundle, SandboxRoot = Root };

        // What launchd does that a rehearsal cannot: a program that is started reads its key and certificate
        // then, and serves with them until it is started again, whatever happens to the files meanwhile.
        System.Started = label =>
        {
            if (label == Layout.DaemonLabel)
            {
                Controller.DaemonPresents = InstalledPin(Layout.DaemonCertificate);
            }
            else if (label == Layout.WebLabel)
            {
                Controller.DashboardPresents = InstalledPin(Layout.DashboardCertificate);
            }
        };
    }

    public string Root { get; }

    public string Bundle { get; }

    public string EngineHome { get; }

    public string EngineBinary { get; }

    /// <summary>A place that is neither the old engine's nor the installation's: where a planted link points.</summary>
    public string Elsewhere => Path.Combine(_directory, "elsewhere");

    public InstallSettings Settings { get; set; }

    public ScriptedSystem System { get; }

    public FakeEngineController Controller { get; }

    public StringWriter Output { get; private set; } = new();

    public FixedTime Time { get; } = new(new DateTimeOffset(2026, 10, 10, 12, 0, 0, TimeSpan.Zero));

    /// <summary>The key an installed certificate carries, or null when no certificate is installed there.</summary>
    public ServerPin? InstalledPin(string installedPath)
    {
        if (!File.Exists(Real(installedPath)))
        {
            return null;
        }

        using var certificate = InstalledCertificate(installedPath);
        return ServerPin.Of(certificate);
    }

    public X509Certificate2 InstalledCertificate(string installedPath) => X509Certificate2.CreateFromPem(ReadInstalled(installedPath));

    /// <summary>
    /// Has an installed path belong to someone else, or have another mode, as if something had changed it
    /// since the installer wrote it. A rehearsal cannot change ownership, so what it would be is written down
    /// where the installer's own rehearsal keeps it, and the next run reads it there.
    /// </summary>
    public void Reown(string installedPath, string owner, string group, int mode)
    {
        var ledger = Path.Combine(Root, ".switchboard-rehearsal");
        var lines = File.ReadAllLines(ledger);
        var found = Array.FindIndex(lines, line => line.StartsWith($"own\t{installedPath}\t", StringComparison.Ordinal));
        if (found < 0)
        {
            throw new InvalidOperationException($"The installer has not written {installedPath}.");
        }

        lines[found] = string.Join('\t', "own", installedPath, owner, group, mode.ToString(global::System.Globalization.CultureInfo.InvariantCulture));
        File.WriteAllLines(ledger, lines);
    }

    /// <summary>
    /// Makes what is installed look as a release from before the identities left it: no identity, no directory
    /// for a served key, no log directory of a program's own, and job definitions and a command that know of
    /// none of them. Its programs bind their own ports and present no key. Returns what those job definitions
    /// and that command hold, by installed path.
    /// </summary>
    public IReadOnlyDictionary<string, string> MakeItAsAReleaseFromBeforeLeftIt()
    {
        var layout = Layout;
        foreach (var path in new[] { layout.IdentityDirectory, layout.DaemonRunDirectory, layout.WebRunDirectory, layout.DaemonLogDirectory, layout.WebLogDirectory })
        {
            System.Delete(path);
        }

        static string Without(string text, string pattern) => global::System.Text.RegularExpressions.Regex.Replace(text, pattern, string.Empty, global::System.Text.RegularExpressions.RegexOptions.Singleline);
        const string Told = @"\t\t<key>(Transport__\w+|App__LogDirectory|Web__DaemonCertificate|Web__LogDirectory)</key>\n\t\t<string>[^<]*</string>\n";
        const string Sockets = @"\t<key>Sockets</key>\n\t<dict>\n.*?\n\t</dict>\n";

        var before = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var definition in new[] { layout.DaemonPlist, layout.WebPlist })
        {
            before[definition] = Without(Without(Without(ReadInstalled(definition), Told), Sockets), "<!--.*?-->\n");
            System.WriteFile(definition, Encoding.UTF8.GetBytes(before[definition]), Layout.Root, Layout.Wheel, 644);
        }

        // That release had only the service-account launch. Keep the fixed prefix and sudo line, without
        // today's caller dispatch, certificate environment, or startup variable.
        var wrapper = ReadInstalled(layout.Wrapper);
        before[layout.Wrapper] = wrapper[..wrapper.IndexOf("as_caller=false\n", StringComparison.Ordinal)]
            + wrapper[wrapper.IndexOf("exec /usr/bin/sudo ", StringComparison.Ordinal)..]
                .Replace("  SWITCHBOARD_CLI_STARTUP=InstalledStore \\\n", string.Empty, StringComparison.Ordinal);
        System.WriteFile(layout.Wrapper, Encoding.UTF8.GetBytes(before[layout.Wrapper]), Layout.Root, Layout.Wheel, 755);

        if (before.Values.Any(text => text.Contains("identity", StringComparison.Ordinal) || text.Contains("Sockets", StringComparison.Ordinal) || text.Contains("scratch", StringComparison.Ordinal)))
        {
            throw new InvalidOperationException("What was written still knows of the identities or of the sockets.");
        }

        Controller.DaemonPresents = null;
        Controller.DashboardPresents = null;
        return before;
    }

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
        return new InstallContext(Settings, System, Controller, new PlainOutput(Output), Time);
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

    /// <summary>Stands in for a file that only root may read. Returns where it is.</summary>
    public string WriteRootsSecret(string name = "roots-own-file")
    {
        Directory.CreateDirectory(Elsewhere);
        var path = Path.Combine(Elsewhere, name);
        File.WriteAllText(path, $"private-key: {RootsSecret}\n");
        return path;
    }

    /// <summary>The installed files that hold what only root may read. Empty unless a link was followed.</summary>
    public IReadOnlyList<string> InstalledFilesHoldingRootsSecret() =>
        [.. InstalledFiles().Where(file => File.ReadAllText(Root + file).Contains(RootsSecret, StringComparison.Ordinal))];

    /// <summary>Every file beneath the sandbox root, as installed paths.</summary>
    public IReadOnlyList<string> InstalledFiles() =>
        [.. Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories).Select(file => file[Root.Length..]).Order(StringComparer.Ordinal)];

    public static JsonElement Report(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    /// <summary>A path with every link on the way to it replaced by what the link names.</summary>
    public static string WithoutLinks(string path)
    {
        var real = "/";
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            var next = Path.Combine(real, part);
            real = new DirectoryInfo(next).LinkTarget is { } target ? Path.GetFullPath(target, real) : next;
        }

        return real;
    }

    private static void WriteScript(string path, string script)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, script + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }
}

/// <summary>A clock that stands still until a test moves it.</summary>
internal sealed class FixedTime(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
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

    public Func<string, bool>? RefuseBootstrap { get; set; }

    /// <summary>The definitions launchd read when it loaded each job, not what is on disk later.</summary>
    public Dictionary<string, string> LoadedDefinitions { get; } = [];

    public HashSet<int> Alive { get; } = [];

    public Dictionary<int, string> WorkingDirectories { get; } = [];

    public Dictionary<int, string> Executables { get; } = [];

    /// <summary>Who runs a process of the listing. One that is not named here was started by root and runs as root.</summary>
    public Dictionary<int, ProcessOwner> Owners { get; } = [];

    /// <summary>The processes that run as an account, for as long as the test leaves them there.</summary>
    public Dictionary<string, List<int>> ProcessesByAccount { get; } = [];

    /// <summary>Whether the system can say which processes run as an account.</summary>
    public bool ProcessesCanBeListed { get; set; } = true;

    /// <summary>Every program the installer ran and waited for, in order.</summary>
    public List<string> Ran { get; } = [];

    public string ProcessListing { get; set; } = string.Empty;

    /// <summary>Whether a process asked to stop does.</summary>
    public bool ProcessesObey { get; set; } = true;

    /// <summary>What the real machine would say about a path, for the checks a rehearsal skips.</summary>
    public Dictionary<string, PathInfo> RealPaths { get; } = [];

    public bool IsPrivileged { get; set; }

    /// <summary>Called with a job's label each time launchd would start its program: when it is loaded, and when it is restarted.</summary>
    public Action<string>? Started { get; set; }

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

    /// <summary>Called with the path each time the installer is about to read a file to adopt it.</summary>
    public Action<string>? BeforeAdopting { get; set; }

    public Adopted ReadForAdoption(string path, long limit)
    {
        BeforeAdopting?.Invoke(path);
        return _disk.ReadForAdoption(path, limit);
    }

    public IReadOnlyList<AdoptedEntry> ReadTreeForAdoption(string directory, AdoptionLimits limits) => _disk.ReadTreeForAdoption(directory, limits);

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
        if (RefusedJobs.Contains(label) || RefuseBootstrap?.Invoke(plistPath) == true)
        {
            Actions.Add($"bootstrap {label} (refused)");
            return new CommandResult(5, string.Empty, "Bootstrap failed: 5: Input/output error");
        }

        Actions.Add($"bootstrap {label}");
        LoadedJobs.Add(label);
        LoadedDefinitions[label] = Encoding.UTF8.GetString(ReadFile(plistPath));
        Started?.Invoke(label);
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public CommandResult BootOutJob(string label)
    {
        Actions.Add($"bootout {label}");
        LoadedJobs.Remove(label);
        LoadedDefinitions.Remove(label);
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public CommandResult RestartJob(string label)
    {
        Actions.Add($"restart {label}");
        Started?.Invoke(label);
        return new CommandResult(0, string.Empty, string.Empty);
    }

    public bool ProcessIsRunning(int processId) => Alive.Contains(processId);

    public IReadOnlyList<int> ProcessesOf(string account) =>
        !ProcessesCanBeListed ? throw new InvalidOperationException($"The processes of {account} could not be listed.")
        : ProcessesByAccount.TryGetValue(account, out var processes) ? [.. processes]
        : [];

    public void Terminate(int processId)
    {
        Actions.Add($"terminate {processId}");
        if (ProcessesObey)
        {
            Alive.Remove(processId);
        }
    }

    // The scripted listing holds whole command lines. The system is asked for them in two ways: every process
    // with who runs it and its program alone, in columns as the system pads them, or one process with its whole
    // command line.
    private string Processes(string[] arguments)
    {
        var lines = ProcessListing.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(line => (Id: line[..line.IndexOf(' ', StringComparison.Ordinal)], Command: line[(line.IndexOf(' ', StringComparison.Ordinal) + 1)..].Trim()));

        return Array.IndexOf(arguments, "-p") is var flag and >= 0
            ? string.Concat(lines.Where(line => line.Id == arguments[flag + 1]).Select(line => line.Command + "\n"))
            : string.Concat(lines.Select(line =>
            {
                var owner = Owners.GetValueOrDefault(int.Parse(line.Id, global::System.Globalization.CultureInfo.InvariantCulture), ProcessOwner.Root);
                return $"{line.Id,5} {owner.UserId,5} {owner.RealUserId,5} {owner.Account,-16} {ProcessTable.ProgramOf(line.Command)}\n";
            }));
    }

    public CommandResult Run(string program, params string[] arguments)
    {
        Ran.Add(program);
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
                // The stand-in for the engine binary, which really is run.
                return _disk.Run(program, arguments);
        }
    }
}

/// <summary>Who runs a process: the account the system names, and the two user ids a process carries.</summary>
internal sealed record ProcessOwner(string Account, int UserId, int RealUserId)
{
    public static ProcessOwner Root { get; } = new("root", 0, 0);

    /// <summary>An ordinary account that started the process itself.</summary>
    public static ProcessOwner Ordinary(string account) => new(account, 501, 501);

    /// <summary>An ordinary account that started a program which takes root's authority by itself.</summary>
    public static ProcessOwner OrdinaryThroughASetUserIdProgram { get; } = new("root", 0, 501);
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

    /// <summary>The key the running daemon serves with: the one it read when it was last started. Null until it is started.</summary>
    public ServerPin? DaemonPresents { get; set; }

    /// <summary>The same for the web gateway.</summary>
    public ServerPin? DashboardPresents { get; set; }

    /// <summary>The key each check was bound to, in order: the installer accepts a service by that key alone.</summary>
    public List<(string Service, ServerPin Pin)> BoundTo { get; } = [];

    public List<string> Asked { get; } = [];

    public List<global::System.Net.IPAddress> LocalAddresses { get; } = [];

    public string? TcpAddressRefusal(string address) =>
        new HttpEngineController(() => LocalAddresses, () => throw new InvalidOperationException("No HTTP is sent by this stand-in.")).TcpAddressRefusal(address);

    public Task<JsonElement?> ReadConfigsOverTcpAsync(string address, string? secret, CancellationToken cancellationToken)
    {
        var controller = new HttpEngineController(() => LocalAddresses, () => new TcpHandler(() =>
        {
            Asked.Add($"configs at {address} with {(secret is null ? "no secret" : "secret " + secret)}");
            return OldEngine is { } report
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(report.GetRawText()) }
                : new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
        }));
        return controller.ReadConfigsOverTcpAsync(address, secret, cancellationToken);
    }

    public Task<JsonElement?> ReadConfigsOverSocketAsync(string socketPath, CancellationToken cancellationToken)
    {
        Asked.Add($"configs on {socketPath}");
        return Task.FromResult(InstalledEngine);
    }

    public Task<ControllerAnswer> ProbeTcpAsync(string address, CancellationToken cancellationToken)
    {
        var controller = new HttpEngineController(() => LocalAddresses, () => new TcpHandler(() =>
        {
            Asked.Add($"probe {address}");
            return new HttpResponseMessage(FormerAddress switch
            {
                ControllerAnswer.Open => HttpStatusCode.OK,
                ControllerAnswer.DemandsSecret => HttpStatusCode.Unauthorized,
                _ => HttpStatusCode.NotFound,
            });
        }));
        return controller.ProbeTcpAsync(address, cancellationToken);
    }

    // TCP requests pass through the real sender's address check, then are answered without opening a socket.
    private sealed class TcpHandler(Func<HttpResponseMessage> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(answer());
    }

    public Task<ServiceAnswer> DaemonIsHealthyAsync(int port, ServerPin pin, CancellationToken cancellationToken)
    {
        Asked.Add($"health {port}");
        BoundTo.Add(("daemon", pin));
        return Task.FromResult(Answer(DaemonIsHealthy, DaemonPresents, pin, port));
    }

    public Task<ServiceAnswer> DashboardIsServedAsync(int port, ServerPin pin, CancellationToken cancellationToken)
    {
        Asked.Add($"dashboard {port}");
        BoundTo.Add(("dashboard", pin));
        return Task.FromResult(Answer(DashboardIsServed, DashboardPresents, pin, port));
    }

    // As the real check answers: up only when what runs presents the key that was asked for.
    private static ServiceAnswer Answer(bool answers, ServerPin? presents, ServerPin asked, int port) =>
        !answers || presents is null ? ServiceAnswer.NotUp($"nothing accepts a connection on port {port}")
        : presents.Value != asked ? ServiceAnswer.NotUp($"what answers on port {port} presented another key, {presents}")
        : ServiceAnswer.Up;

    public Task<bool> AcceptsConnectionsAsync(int port, CancellationToken cancellationToken)
    {
        Asked.Add($"connect {port}");
        return Task.FromResult(ProxyPortIsOpen);
    }
}
