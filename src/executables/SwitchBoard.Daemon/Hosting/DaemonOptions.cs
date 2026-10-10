using System.ComponentModel.DataAnnotations;
using Serilog.Events;

namespace SwitchBoard.Daemon.Hosting;

public sealed class DaemonOptions
{
    public const string SectionName = "App";
    public const int DefaultPort = 7780;

    /// <summary>Largest request body the API accepts. Every request SwitchBoard defines is a few hundred bytes.</summary>
    public const long MaxRequestBodyBytes = 64 * 1024;

    /// <summary>Loopback port the API listens on. The address itself is not configurable.</summary>
    [Range(1024, 65535)]
    public int Port { get; set; } = DefaultPort;

    public bool MigrateDatabaseOnStartup { get; set; } = true;

    public LogEventLevel LogLevel { get; set; } = LogEventLevel.Information;
}
