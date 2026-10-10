using System.ComponentModel.DataAnnotations;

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

    public Uri Daemon => new($"http://127.0.0.1:{DaemonPort}/");

    public string ResolveDashboardDirectory() =>
        Path.GetFullPath(string.IsNullOrWhiteSpace(DashboardDirectory) ? Path.Combine(AppContext.BaseDirectory, "..", "dashboard") : DashboardDirectory);
}
