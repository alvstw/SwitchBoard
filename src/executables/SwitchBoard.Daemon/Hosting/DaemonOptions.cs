using System.ComponentModel.DataAnnotations;
using Serilog.Events;

namespace SwitchBoard.Daemon.Hosting;

public sealed class DaemonOptions
{
    public const string SectionName = "App";
    public const int DefaultPort = 7780;

    /// <summary>Loopback port the API listens on. The address itself is not configurable.</summary>
    [Range(1024, 65535)]
    public int Port { get; set; } = DefaultPort;

    public bool MigrateDatabaseOnStartup { get; set; } = true;

    public LogEventLevel LogLevel { get; set; } = LogEventLevel.Information;

    /// <summary>
    /// The directory of the daemon's own that its log is kept in, rolled and capped by the three settings
    /// below. An installed daemon has one. Without it the log goes to the program's output, which nothing caps.
    /// </summary>
    public string? LogDirectory { get; set; }

    /// <summary>The size a file of the log is rolled at.</summary>
    [Range(1, 100)]
    public int LogFileMegabytes { get; set; } = DefaultLogFileMegabytes;

    /// <summary>How many files of the log there are at most, the one being written among them.</summary>
    [Range(2, 20)]
    public int LogFiles { get; set; } = DefaultLogFiles;

    /// <summary>How many days a rolled file of the log is kept.</summary>
    [Range(1, 365)]
    public int LogDays { get; set; } = DefaultLogDays;

    public const int DefaultLogFileMegabytes = 10;
    public const int DefaultLogFiles = 5;
    public const int DefaultLogDays = 30;

    /// <summary>The log's file in its directory. Rolled files carry a number after the name.</summary>
    public const string LogFileName = "daemon.log";

    /// <summary>
    /// How long a line may wait in memory before it is written. A log is not critical, so a daemon that is
    /// killed may lose this much of what it had to say, and the disk is written once in that time and not
    /// for every line.
    /// </summary>
    public static readonly TimeSpan LogWrittenEvery = TimeSpan.FromSeconds(2);
}
