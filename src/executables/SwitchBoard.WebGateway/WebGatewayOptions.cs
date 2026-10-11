using System.ComponentModel.DataAnnotations;
using Microsoft.Extensions.Options;

namespace SwitchBoard.WebGateway;

public sealed class WebGatewayOptions
{
    public const string SectionName = "Web";
    public const int DefaultPort = 7781;
    public const int DefaultDaemonPort = 7780;

    /// <summary>The API's requests are a few hundred bytes. Nothing larger is passed on.</summary>
    public const long MaxRequestBodyBytes = 64 * 1024;

    /// <summary>Loopback port the dashboard is served on. The address itself is not configurable.</summary>
    [Range(1024, 65535)]
    public int Port { get; set; } = DefaultPort;

    // SECURITY INVARIANT: only the daemon's port can be chosen, never its address. The gateway passes requests
    // on to this machine's own loopback interface and cannot be pointed anywhere else.
    /// <summary>Loopback port of the SwitchBoard daemon that API calls are passed on to.</summary>
    [Range(1024, 65535)]
    public int DaemonPort { get; set; } = DefaultDaemonPort;

    /// <summary>The built dashboard. Defaults to the <c>dashboard</c> directory beside this program's own.</summary>
    public string? DashboardDirectory { get; set; }

    // SECURITY INVARIANT: the gateway passes a call on only to the daemon whose key this certificate carries.
    // Whatever else answers on the daemon's port, a process that took it while the daemon was restarting,
    // cannot finish the handshake and is never sent a token.
    /// <summary>The daemon's certificate. The gateway binds to its key and to nothing else.</summary>
    public string? DaemonCertificate { get; set; }

    /// <summary>
    /// The directory of the gateway's own that its log is kept in, rolled and capped by the three settings
    /// below. An installed gateway has one. Without it the log goes to the program's output, which nothing caps.
    /// </summary>
    public string? LogDirectory { get; set; }

    /// <summary>The size a file of the log is rolled at.</summary>
    [Range(1, 100)]
    public int LogFileMegabytes { get; set; } = Logging.LogLimits.DefaultFileMegabytes;

    /// <summary>How many files of the log there are at most, the one being written among them.</summary>
    [Range(2, 20)]
    public int LogFiles { get; set; } = Logging.LogLimits.DefaultFiles;

    /// <summary>How many days a rolled file of the log is kept.</summary>
    [Range(1, 365)]
    public int LogDays { get; set; } = Logging.LogLimits.DefaultDays;

    /// <summary>The log's name, which its files begin with.</summary>
    public const string LogName = "web";

    public Uri Daemon => new($"https://127.0.0.1:{DaemonPort}/");

    /// <summary>
    /// The key the daemon is accepted by, read from its certificate. Null when no certificate is named, or
    /// when what is there cannot be read as one.
    /// </summary>
    public SwitchBoard.Transport.ServerPin? ReadDaemonPin()
    {
        if (string.IsNullOrWhiteSpace(DaemonCertificate) || !Path.IsPathFullyQualified(DaemonCertificate))
        {
            return null;
        }

        try
        {
            var file = new FileInfo(DaemonCertificate);
            if (!file.Exists || file.Length > SwitchBoard.Transport.Serving.LargestIdentityFileBytes)
            {
                return null;
            }

            using var certificate = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(File.ReadAllText(DaemonCertificate));
            return SwitchBoard.Transport.ServerPin.Of(certificate);
        }
        catch (Exception unreadable) when (unreadable is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    public string ResolveDashboardDirectory() =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(DashboardDirectory) ? Path.Combine(AppContext.BaseDirectory, "..", "dashboard") : DashboardDirectory);
}

/// <summary>
/// Checks the ranges above. The check is generated when the program is built, so it does not look the options
/// up by reflection, which a natively compiled program cannot be relied on to do.
/// </summary>
[OptionsValidator]
internal sealed partial class WebGatewayOptionsValidator : IValidateOptions<WebGatewayOptions>;
