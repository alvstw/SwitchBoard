using System.Net;
using System.Text.RegularExpressions;
using SwitchBoard.Daemon.Hosting;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The daemon's own log: given a directory it keeps its log there, in files that are rolled and capped, and
/// what it has to say is in them when it stops.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed partial class DaemonLogFileTests : IDisposable
{
    private readonly string _logs = Path.Combine(Directory.CreateTempSubdirectory("switchboard-daemon-log-").FullName, "daemon");

    public void Dispose() => Directory.Delete(Path.GetDirectoryName(_logs)!, recursive: true);

    [GeneratedRegex(@"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}Z (VRB|DBG|INF|WRN|ERR|FTL)\] [^ ]+: ")]
    private static partial Regex ALine();

    [Fact]
    public async Task Given_a_directory_the_daemon_keeps_its_log_there_and_it_is_written_when_the_daemon_stops()
    {
        using (var daemon = new DaemonFactory { Settings = { ["App:LogDirectory"] = _logs } })
        {
            using var client = daemon.CreateClient();
            using var health = await client.GetAsync(new Uri("/health", UriKind.Relative));
            Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        }

        var lines = File.ReadAllLines(Path.Combine(_logs, DaemonOptions.LogFileName));
        // What it said while it started and while it stopped, each as the one line the log's readers expect.
        Assert.NotEmpty(lines);
        Assert.Contains(lines, line => line.Contains(" INF] ", StringComparison.Ordinal));
        Assert.All(lines.Where(line => line.StartsWith('[')), line => Assert.Matches(ALine(), line));
    }

    // The log's cap is its files, their size, and their age. Each is named, and each has a range.
    [Fact]
    public void What_the_log_keeps_is_ten_megabytes_five_files_and_thirty_days_unless_a_setting_says_otherwise()
    {
        var options = new DaemonOptions();

        Assert.Equal(10, options.LogFileMegabytes);
        Assert.Equal(5, options.LogFiles);
        Assert.Equal(30, options.LogDays);
        Assert.Equal(TimeSpan.FromSeconds(2), DaemonOptions.LogWrittenEvery);
        Assert.Null(options.LogDirectory);
    }

    [Theory]
    [InlineData("App:LogFileMegabytes", "0")]
    [InlineData("App:LogFileMegabytes", "101")]
    [InlineData("App:LogFiles", "1")]
    [InlineData("App:LogFiles", "21")]
    [InlineData("App:LogDays", "0")]
    [InlineData("App:LogDays", "366")]
    public void A_size_of_the_log_outside_its_range_stops_the_daemon_from_starting(string key, string value)
    {
        using var daemon = new DaemonFactory { Settings = { [key] = value } };

        var refused = Assert.ThrowsAny<Exception>(() => daemon.CreateClient());

        Assert.Contains(key.Split(':')[1], refused.ToString(), StringComparison.Ordinal);
    }
}
