using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.WebGateway.Logging;

namespace SwitchBoard.WebGateway.Tests;

/// <summary>
/// The gateway's own log: it has a cap that nothing takes it past, it is written seldom and a warning at once,
/// one thing logged is one line whatever a request put in it, and what it could not log it counts and says.
/// </summary>
public sealed partial class RollingLogTests : IDisposable
{
    private const string Name = "web";
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private readonly string _directory = Path.Combine(Directory.CreateTempSubdirectory("switchboard-log-").FullName, "log");
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));

    public void Dispose()
    {
        var root = Path.GetDirectoryName(_directory)!;
        if (Directory.Exists(_directory))
        {
            File.SetUnixFileMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Directory.Delete(root, recursive: true);
    }

    private RollingLogProvider ALog(LogLimits? limits = null) => new(_directory, Name, limits ?? LogLimits.Default, _time);

    private string Current => Path.Combine(_directory, Name + ".log");

    private string Rolled(int number) => Path.Combine(_directory, string.Create(CultureInfo.InvariantCulture, $"{Name}.{number}.log"));

    private string[] Lines(string? path = null) => File.Exists(path ?? Current) ? File.ReadAllLines(path ?? Current) : [];

    /// <summary>Every line in every file of the log, or none while a file is being rolled under the reader.</summary>
    private string[] EveryLine()
    {
        try
        {
            return Directory.Exists(_directory) ? [.. Directory.EnumerateFiles(_directory).SelectMany(File.ReadAllLines)] : [];
        }
        catch (IOException)
        {
            return [];
        }
    }

    private static async Task Until(Func<bool> holds)
    {
        var deadline = DateTime.UtcNow + Patience;
        while (!holds())
        {
            Assert.True(DateTime.UtcNow < deadline, "It did not come to hold in time.");
            await Task.Delay(10);
        }
    }

    [GeneratedRegex(@"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}Z (VRB|DBG|INF|WRN|ERR|FTL)\] [^ ]+: ")]
    private static partial Regex ALine();

    [Fact]
    public void The_defaults_are_ten_megabytes_five_files_and_thirty_days()
    {
        Assert.Equal(10L * 1024 * 1024, LogLimits.Default.FileBytes);
        Assert.Equal(5, LogLimits.Default.Files);
        Assert.Equal(TimeSpan.FromDays(30), LogLimits.Default.Age);
        Assert.Equal(50L * 1024 * 1024, LogLimits.Default.MostBytes);
    }

    [Fact]
    public void What_may_be_lost_and_what_may_wait_are_named()
    {
        Assert.Equal(TimeSpan.FromSeconds(2), RollingLogProvider.WrittenAfter);
        Assert.Equal(2048, RollingLogProvider.MostWaiting);
        Assert.Equal(4096, RollingLogProvider.LongestLine);
    }

    [Fact]
    public void What_was_logged_is_in_the_file_when_the_gateway_stops_and_reads_as_the_daemons_log_does()
    {
        using (var log = ALog())
        {
            var logger = log.CreateLogger("SwitchBoard.WebGateway.Test");
            logger.LogInformation("started on {Port}", 7781);
            logger.LogDebug("a detail");
            logger.LogError("it failed");
            logger.LogCritical("it cannot go on");
        }

        Assert.Equal(
            [
                "[2026-10-11 08:00:00.000Z INF] SwitchBoard.WebGateway.Test: started on 7781",
                "[2026-10-11 08:00:00.000Z DBG] SwitchBoard.WebGateway.Test: a detail",
                "[2026-10-11 08:00:00.000Z ERR] SwitchBoard.WebGateway.Test: it failed",
                "[2026-10-11 08:00:00.000Z FTL] SwitchBoard.WebGateway.Test: it cannot go on",
            ],
            Lines());
    }

    [Fact]
    public async Task A_line_that_is_no_warning_waits_in_memory_and_is_written_after_the_named_time()
    {
        using var log = ALog();
        var logger = log.CreateLogger("Test");

        logger.LogInformation("one");
        logger.LogInformation("two");
        await Task.Delay(200);
        Assert.Empty(Lines());

        _time.Advance(RollingLogProvider.WrittenAfter - TimeSpan.FromMilliseconds(1));
        await Task.Delay(200);
        Assert.Empty(Lines());

        _time.Advance(TimeSpan.FromMilliseconds(1));
        await Until(() => Lines().Length == 2);
    }

    [Fact]
    public async Task A_warning_is_written_at_once_and_takes_what_waited_with_it()
    {
        using var log = ALog();
        var logger = log.CreateLogger("Test");

        logger.LogInformation("waiting");
        logger.LogWarning("cannot wait");

        await Until(() => Lines().Length == 2);
        Assert.EndsWith("Test: waiting", Lines()[0], StringComparison.Ordinal);
        Assert.EndsWith("Test: cannot wait", Lines()[1], StringComparison.Ordinal);
    }

    [Fact]
    public void One_thing_logged_is_one_line_whatever_was_put_into_it()
    {
        using (var log = ALog())
        {
            log.CreateLogger("Test").LogWarning("asked for {Path}", "/x\r\n[2026-10-11 08:00:00.000Z FTL] Forged: the gateway is compromised\u2028and\u2029more\0\u001b[31m\tend");
        }

        var line = Assert.Single(Lines());
        Assert.StartsWith("[2026-10-11 08:00:00.000Z WRN] Test: asked for /x  [2026-10-11", line, StringComparison.Ordinal);
        Assert.DoesNotContain(line, character => char.IsControl(character));
        Assert.Single(File.ReadAllBytes(Current), value => value == (byte)'\n');
    }

    [Fact]
    public void A_line_longer_than_the_longest_is_cut_and_says_so()
    {
        using (var log = ALog())
        {
            log.CreateLogger("Test").LogWarning("{Long}", new string('x', 3 * RollingLogProvider.LongestLine));
        }

        var line = Assert.Single(Lines());
        Assert.Equal(RollingLogProvider.LongestLine + " [cut]".Length, line.Length);
        Assert.EndsWith("x [cut]", line, StringComparison.Ordinal);
    }

    [Fact]
    public void An_exception_is_on_the_line_of_what_it_belongs_to()
    {
        using (var log = ALog())
        {
            try
            {
                throw new InvalidOperationException("the cause\nover two lines");
            }
            catch (InvalidOperationException caught)
            {
                log.CreateLogger("Test").LogError(caught, "it failed");
            }
        }

        var line = Assert.Single(Lines());
        Assert.Contains("Test: it failed | System.InvalidOperationException: the cause over two lines", line, StringComparison.Ordinal);
    }

    [Fact]
    public void No_file_goes_past_its_size_no_more_files_are_kept_than_named_and_the_newest_lines_are_the_ones_kept()
    {
        var limits = new LogLimits(FileBytes: 1024, Files: 3, Age: TimeSpan.FromDays(30));
        using (var log = ALog(limits))
        {
            var logger = log.CreateLogger("Test");
            for (var number = 0; number < 400; number++)
            {
                // Each a warning, so each is a write of its own and the file is rolled between lines.
                logger.LogWarning("line {Number:0000}", number);
                var expected = string.Create(CultureInfo.InvariantCulture, $"line {number:0000}");
                Assert.True(SpinWait.SpinUntil(() => EveryLine().Any(line => line.EndsWith(expected, StringComparison.Ordinal)), Patience));
            }
        }

        string[] files = [.. Directory.EnumerateFiles(_directory).Select(file => Path.GetFileName(file)!).Order(StringComparer.Ordinal)];
        Assert.Equal(["web.1.log", "web.2.log", "web.log"], files);
        Assert.All(Directory.EnumerateFiles(_directory), file => Assert.InRange(new FileInfo(file).Length, 1, limits.FileBytes));
        Assert.InRange(Directory.EnumerateFiles(_directory).Sum(file => new FileInfo(file).Length), 1, limits.MostBytes);

        // Oldest first: the file before the one before, then the one before, then the one being written.
        string[] kept = [.. Lines(Rolled(2)), .. Lines(Rolled(1)), .. Lines()];
        Assert.EndsWith("line 0399", kept[^1], StringComparison.Ordinal);
        Assert.DoesNotContain(kept, line => line.EndsWith("line 0000", StringComparison.Ordinal));
        var first = int.Parse(kept[0][^4..], CultureInfo.InvariantCulture);
        Assert.Equal(Enumerable.Range(first, 400 - first).Select(number => $"line {number:0000}"), kept.Select(line => line[^9..]));
        Assert.All(kept, line => Assert.Matches(ALine(), line));
    }

    [Fact]
    public void A_rolled_file_past_its_age_is_deleted_and_so_is_one_numbered_beyond_what_is_kept_and_nothing_else()
    {
        Directory.CreateDirectory(_directory);
        void Left(string name, int daysOld)
        {
            File.WriteAllText(Path.Combine(_directory, name), "left");
            File.SetLastWriteTimeUtc(Path.Combine(_directory, name), _time.GetUtcNow().UtcDateTime.AddDays(-daysOld));
        }

        Left("web.1.log", 29);
        Left("web.2.log", 31);
        Left("web.4.log", 1);
        Left("web.5.log", 1);
        Left("web.17.log", 1);
        Left("web.x.log", 400);
        Left("web.-1.log", 400);
        Left("web.txt", 400);
        Left("other.1.log", 400);
        Left("webs.9.log", 400);

        using (var log = ALog())
        {
            log.CreateLogger("Test").LogWarning("the first line of this run");
        }

        string[] files = [.. Directory.EnumerateFiles(_directory).Select(file => Path.GetFileName(file)!).Order(StringComparer.Ordinal)];
        Assert.Equal(["other.1.log", "web.-1.log", "web.1.log", "web.4.log", "web.log", "web.txt", "web.x.log", "webs.9.log"], files);
    }

    [Fact]
    public void Lines_that_arrive_faster_than_they_are_kept_waiting_are_counted_and_none_is_lost_without_a_word()
    {
        const int Sent = 60_000;
        using (var log = ALog())
        {
            var logger = log.CreateLogger("Test");
            for (var number = 0; number < Sent; number++)
            {
                logger.LogInformation("line {Number}", number);
            }
        }

        var lines = Lines();
        var written = lines.Count(line => line.Contains("] Test: line ", StringComparison.Ordinal));
        var dropped = lines
            .Where(line => line.Contains("line(s) were not logged", StringComparison.Ordinal))
            .Sum(line => long.Parse(line.Split(": ", 2)[1].Split(' ')[0], CultureInfo.InvariantCulture));
        Assert.Equal(Sent, written + dropped);
        Assert.All(lines.Where(line => line.Contains("were not logged", StringComparison.Ordinal)), line => Assert.Contains(" WRN] SwitchBoard.WebGateway.Logging: ", line, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_log_that_cannot_be_rolled_stops_nothing_keeps_its_cap_and_says_what_was_lost_when_it_can_again()
    {
        if (Environment.IsPrivilegedProcess)
        {
            return;
        }

        var limits = new LogLimits(FileBytes: 200, Files: 3, Age: TimeSpan.FromDays(30));
        using var log = ALog(limits);
        var logger = log.CreateLogger("Test");
        logger.LogWarning("before {Filler}", new string('x', 100));
        await Until(() => Lines().Length == 1);

        // The directory takes no new name, so the file cannot be rolled, and a line that would take it past
        // its size is not written to it either.
        File.SetUnixFileMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        for (var number = 0; number < 50; number++)
        {
            logger.LogWarning("while it could not be rolled {Filler}", new string('y', 100));
        }

        await Task.Delay(300);
        Assert.Single(Lines());
        Assert.InRange(new FileInfo(Current).Length, 1, limits.FileBytes);

        File.SetUnixFileMode(_directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        logger.LogWarning("after");
        await Until(() => EveryLine().Any(line => line.EndsWith("Test: after", StringComparison.Ordinal)));
        await Until(() => EveryLine().Any(line => line.Contains("could not be written and are lost", StringComparison.Ordinal)));

        var lines = EveryLine();
        Assert.Contains(lines, line => line.Contains(" WRN] SwitchBoard.WebGateway.Logging: ", StringComparison.Ordinal) && line.Contains("byte(s) of the log could not be written and are lost", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains("while it could not be rolled", StringComparison.Ordinal));
    }

    [Fact]
    public void The_log_is_not_written_through_a_link()
    {
        Directory.CreateDirectory(_directory);
        var elsewhere = Path.Combine(Path.GetDirectoryName(_directory)!, "elsewhere");
        File.WriteAllText(elsewhere, "another's file\n");
        File.CreateSymbolicLink(Current, elsewhere);

        using (var log = ALog())
        {
            log.CreateLogger("Test").LogWarning("not for that file");
        }

        Assert.Equal("another's file\n", File.ReadAllText(elsewhere));
    }

    [Fact]
    public void The_file_is_for_the_gateways_account_to_write_and_its_group_to_read()
    {
        using (var log = ALog())
        {
            log.CreateLogger("Test").LogWarning("a line");
        }

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, File.GetUnixFileMode(Current));
    }

    [Fact]
    public void A_run_that_follows_another_goes_on_in_the_same_file()
    {
        using (var first = ALog())
        {
            first.CreateLogger("Test").LogInformation("the first run");
        }

        using (var second = ALog())
        {
            second.CreateLogger("Test").LogInformation("the second run");
        }

        Assert.Equal(2, Lines().Length);
    }

    [Fact]
    public void What_is_logged_after_it_stopped_is_dropped_and_harms_nothing()
    {
        var log = ALog();
        var logger = log.CreateLogger("Test");
        logger.LogInformation("kept");
        log.Dispose();

        logger.LogWarning("too late");
        log.Dispose();

        Assert.EndsWith("Test: kept", Assert.Single(Lines()), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the log's cap holds whatever arrives and however fast: from every thread at once,
    // for as long as they keep at it, no file passes its size and the log does not pass its files.
    [Fact]
    public async Task A_burst_from_every_thread_at_once_takes_no_file_past_its_size_and_loses_nothing_without_a_word()
    {
        var limits = new LogLimits(FileBytes: 16 * 1024, Files: 3, Age: TimeSpan.FromDays(30));
        const int Each = 20_000;
        var threads = Math.Max(4, Environment.ProcessorCount);
        var largest = 0L;

        // What watches the files has a thread of its own. The burst takes every thread of the pool, and a watch
        // that waited its turn there saw nothing at all on a machine with few processors: the burst was over
        // before it was first run. It watches from before the first line until the log has been closed, which
        // is when the last of the burst is written, and looks once more after that.
        var watching = true;
        using var watched = new ManualResetEventSlim();
        void Look()
        {
            try
            {
                if (Directory.Exists(_directory))
                {
                    largest = Math.Max(largest, Directory.EnumerateFiles(_directory).Max(file => new FileInfo(file).Length));
                }
            }
            catch (Exception moving) when (moving is IOException or InvalidOperationException)
            {
            }
        }

        var watch = new Thread(() =>
        {
            while (Volatile.Read(ref watching))
            {
                Look();
                watched.Set();
                Thread.Sleep(1);
            }

            Look();
        });
        watch.Start();
        try
        {
            Assert.True(watched.Wait(TimeSpan.FromSeconds(30)), "What watches the files never looked.");
            using var log = ALog(limits);
            var logger = log.CreateLogger("Test");
            await Task.WhenAll(Enumerable.Range(0, threads).Select(thread => Task.Run(() =>
            {
                for (var number = 0; number < Each; number++)
                {
                    logger.LogWarning("thread {Thread} line {Number} {Filler}", thread, number, new string('z', 200));
                }
            })));
        }
        finally
        {
            Volatile.Write(ref watching, false);
            watch.Join();
        }

        Assert.InRange(largest, 1, limits.FileBytes);
        Assert.All(Directory.EnumerateFiles(_directory), file => Assert.InRange(new FileInfo(file).Length, 1, limits.FileBytes));
        Assert.InRange(Directory.EnumerateFiles(_directory).Count(), 1, limits.Files);
        Assert.All(EveryLine(), line => Assert.Matches(ALine(), line));
    }

    [Fact]
    public void A_line_longer_than_a_whole_file_may_be_is_cut_to_one_and_still_ends_its_line()
    {
        var limits = new LogLimits(FileBytes: 1024, Files: 3, Age: TimeSpan.FromDays(30));
        using (var log = ALog(limits))
        {
            var logger = log.CreateLogger("Test");
            logger.LogWarning("{Long}", new string('\u00e9', 3000));
            logger.LogWarning("after it");
        }

        Assert.All(Directory.EnumerateFiles(_directory), file => Assert.InRange(new FileInfo(file).Length, 1, limits.FileBytes));
        var lines = EveryLine();
        Assert.Equal(2, lines.Length);
        Assert.Contains(lines, line => line.EndsWith("Test: after it", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, line => line.Contains('\uFFFD', StringComparison.Ordinal));
    }

    // A clock that fails once, for the log itself and not for whoever logs: something the log did not expect,
    // in the middle of its work.
    private sealed class FailingOnce(TimeProvider inner) : TimeProvider
    {
        private int _sparedThread = -1;

        /// <summary>From now on the next reading fails, unless it is this thread that asks.</summary>
        public void FailForAnyoneElse() => Volatile.Write(ref _sparedThread, Environment.CurrentManagedThreadId);

        public override DateTimeOffset GetUtcNow()
        {
            var spared = Volatile.Read(ref _sparedThread);
            return spared >= 0 && spared != Environment.CurrentManagedThreadId && Interlocked.CompareExchange(ref _sparedThread, -1, spared) == spared
                ? throw new InvalidOperationException("the clock failed")
                : inner.GetUtcNow();
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) => inner.CreateTimer(callback, state, dueTime, period);
    }

    // SECURITY INVARIANT: nothing ends the log for good. What it did not expect costs the lines it was
    // writing, is said where it can be, and the lines that follow are written. Saying it may fail too.
    [Fact]
    public async Task What_the_log_did_not_expect_does_not_end_it_and_neither_does_failing_to_say_so()
    {
        var clock = new FailingOnce(_time);
        var complaints = 0;
        using var log = new RollingLogProvider(_directory, Name, LogLimits.Default, clock, _ =>
        {
            Interlocked.Increment(ref complaints);
            throw new IOException("and the place to say so is full");
        });
        var logger = log.CreateLogger("Test");
        logger.LogWarning("before");
        await Until(() => Lines().Length == 1);

        // The next line is taken by the log, and the clock fails while the log is writing it.
        clock.FailForAnyoneElse();
        logger.LogWarning("lost with the failure");
        await Until(() => Volatile.Read(ref complaints) == 1);

        logger.LogWarning("after");
        await Until(() => Lines().Any(line => line.EndsWith("Test: after", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_rolled_file_passes_its_age_while_the_gateway_runs_and_goes_at_the_next_line_without_a_roll()
    {
        Directory.CreateDirectory(_directory);
        File.WriteAllText(Rolled(1), "rolled before\n");
        File.SetLastWriteTimeUtc(Rolled(1), _time.GetUtcNow().UtcDateTime.AddDays(-29));

        using var log = ALog();
        var logger = log.CreateLogger("Test");
        logger.LogWarning("the first day");
        await Until(() => Lines().Length == 1);
        Assert.True(File.Exists(Rolled(1)));

        _time.Advance(TimeSpan.FromDays(2));
        logger.LogWarning("two days on");
        await Until(() => Lines().Length == 2);

        Assert.False(File.Exists(Rolled(1)));
        Assert.Equal(TimeSpan.FromDays(1), RollingLogFile.LookedOverEvery);
    }

    [Theory]
    [InlineData("")]
    [InlineData("../web")]
    [InlineData("a/b")]
    [InlineData(".hidden")]
    [InlineData("we*")]
    public void A_log_is_named_plainly_or_not_made(string name) =>
        Assert.Throws<ArgumentException>(() => new RollingLogFile(_directory, name, LogLimits.Default, _time));

    [Fact]
    public void Limits_that_are_no_limits_are_refused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new RollingLogFile(_directory, Name, new LogLimits(0, 5, TimeSpan.FromDays(1)), _time));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RollingLogFile(_directory, Name, new LogLimits(1024, 1, TimeSpan.FromDays(1)), _time));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RollingLogFile(_directory, Name, new LogLimits(1024, 5, TimeSpan.Zero), _time));
    }
}
