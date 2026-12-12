using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Composition;
using SwitchBoard.Kernel;

namespace SwitchBoard.Daemon.Hosting;

public sealed record DaemonOptions
{
    internal const int ProductionPort = 7780;
    internal const string InstallationRoot = "/Library/Application Support/SwitchBoard";
    internal const string Usage = "switchboard-daemon [--sandbox-root DIR [--https-port PORT] [--dashboard-dir DIR]] | --help";

    public string? SandboxRoot { get; init; }
    public int HttpsPort { get; init; } = ProductionPort;
    private string BaseDir => SandboxRoot is null
        ? InstallationRoot
        : Path.Combine(SandboxRoot, "Library", "Application Support", "SwitchBoard");
    public string ControlSocketPath { get => field ?? Path.Combine(BaseDir, "run/daemon/control.sock"); init; }
    public string LeafCertificatePath { get => field ?? Path.Combine(BaseDir, "tls/leaf/leaf.pem"); init; }
    public string LeafPrivateKeyPath { get => field ?? Path.Combine(BaseDir, "tls/leaf/leaf.key"); init; }
    public string? DashboardRootPath
    {
        get => field ?? Path.Combine(BaseDir, SandboxRoot is null ? "current/dashboard" : "dashboard");
        init => field = value is null ? null : PhysicalPath(value);
    }
    public string LaunchdSocketName { get; init; } = "https";
    public bool UseLaunchdSocketActivation => SandboxRoot is null;
    public bool AllowOwnUidOnControlSocket => SandboxRoot is not null;
    public SwitchBoardRuntimeOptions Runtime
    {
        get => field ?? (SandboxRoot is null ? new() : SwitchBoardRuntimeOptions.ForSandboxRoot(PhysicalPath(SandboxRoot)));
        init => field = value with
        {
            StoreFilePath = PhysicalPath(value.StoreFilePath),
            StagingDirectoryPath = PhysicalPath(value.StagingDirectoryPath),
            StateDirectoryPath = PhysicalPath(value.StateDirectoryPath),
        };
    }
    public X509Certificate2? OverrideCertificate { get; init; }
    public bool ShowHelp { get; private init; }

    // SQLite NOFOLLOW and the staging adapter reject symlinks, including macOS's standard temporary aliases.
    // Expand only these known prefixes. Never resolve a caller-created link.
    internal static string PhysicalPath(string path) =>
        path.StartsWith("/tmp/", StringComparison.Ordinal) || path.StartsWith("/var/", StringComparison.Ordinal)
            ? "/private" + path : path;

    public static Result<DaemonOptions> ParseArgs(string[] args, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(clock);
        if (args is ["--help"]) return new DaemonOptions { ShowHelp = true };
        string? root = null;
        string? dashboard = null;
        int? port = null;
        var invalid = new InvalidValueError(Usage);
        for (var index = 0; index < args.Length; index += 2)
        {
            if (index + 1 >= args.Length) return invalid;
            var value = args[index + 1];
            switch (args[index])
            {
                case "--sandbox-root" when root is null:
                case "--dashboard-dir" when dashboard is null:
                    if (string.IsNullOrWhiteSpace(value) || value.StartsWith('-') || value.Any(char.IsControl)) return invalid;
                    string directory;
                    try { directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(value)); }
                    catch (Exception e) when (e is ArgumentException or IOException or NotSupportedException) { return invalid; }
                    if (directory == "/" || directory.Equals(InstallationRoot, StringComparison.OrdinalIgnoreCase)) return invalid;
                    if (args[index] == "--sandbox-root") root = directory;
                    else dashboard = directory;
                    break;
                case "--https-port" when port is null &&
                    ushort.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed):
                    port = parsed;
                    break;
                default:
                    return invalid;
            }
        }

        if (root is null && (port.HasValue || dashboard is not null)) return invalid;
        return new DaemonOptions
        {
            SandboxRoot = root,
            DashboardRootPath = dashboard,
            HttpsPort = port ?? ProductionPort,
            Runtime = root is null ? new(Clock: clock) : SwitchBoardRuntimeOptions.ForSandboxRoot(root, clock),
        };
    }
}
