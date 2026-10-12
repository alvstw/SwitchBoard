using System.Diagnostics;
using System.Globalization;
using System.Text;

// SECURITY INVARIANT: no child can write the runner's command files through inherited variables. Only the
// explicitly selected gh child receives credentials; verification never selects that exception. This one
// scrubber is applied after every environment is prepared, including a verification job's own environment.
static class ReleaseChildren
{
    public const int OrdinaryMilliseconds = 60_000;
    public const int UploadMilliseconds = 12 * 60_000;
    public const int PublicationMilliseconds = 20 * 60_000;
    public const int RecoveryMilliseconds = 30_000;
    private const int DrainMilliseconds = 5_000;
    private static Stopwatch? publication;
    private static bool recovering;

    public static void BeginPublication()
    {
        publication = Stopwatch.StartNew();
        recovering = false;
    }

    public static void BeginRecovery()
    {
        publication = Stopwatch.StartNew();
        recovering = true;
    }

    // Fixtures can shorten the real limits without replacing source. No inherited setting can increase a
    // production deadline, and an empty, malformed, zero or negative value changes nothing.
    private static int Shortened(string name, int maximum) =>
        int.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.None, CultureInfo.InvariantCulture, out var asked) && asked > 0
            ? Math.Min(asked, maximum) : maximum;

    private static int Deadline(bool upload, int? milliseconds)
    {
        if (milliseconds is { } explicitLimit) return explicitLimit;
        if (publication is null) return Timeout.Infinite;
        var total = recovering ? Shortened("SWITCHBOARD_RELEASE_RECOVERY_MS", RecoveryMilliseconds)
            : Shortened("SWITCHBOARD_RELEASE_TOTAL_MS", PublicationMilliseconds);
        var child = recovering ? total : upload ? Shortened("SWITCHBOARD_RELEASE_UPLOAD_MS", UploadMilliseconds)
            : Shortened("SWITCHBOARD_RELEASE_CHILD_MS", OrdinaryMilliseconds);
        return (int)Math.Min(child, Math.Max(0, total - publication.ElapsedMilliseconds));
    }

    // SECURITY INVARIANT: no publication child can use the job's whole deadline. A timed-out child is
    // stopped with its descendants and reaped within a bound before recovery starts; recovery has a
    // separate, bounded opportunity to ask. Output draining is bounded too, even after ordinary exit.
    public static void Wait(Process process, bool upload = false, int? milliseconds = null)
    {
        var deadline = Deadline(upload, milliseconds);
        if (process.WaitForExit(deadline)) return;
        Stop(process);
        throw new TimeoutException($"{Path.GetFileName(process.StartInfo.FileName)} passed its publication deadline. It was stopped and waited for.");
    }

    public static void Stop(Process process)
    {
        if (!process.HasExited) process.Kill(entireProcessTree: true);
        if (!process.WaitForExit(5_000))
        {
            throw new TimeoutException($"{Path.GetFileName(process.StartInfo.FileName)} could not be reaped after it was stopped.");
        }
    }

    // Collect as text arrives, rather than keeping partial output inside ReadToEndAsync until every writer
    // closes. Descendants may inherit the pipes even when the child exits; let those pipes go at the bound.
    public static (int ExitCode, string Output, string Error) Capture(Process process, bool upload = false, int? milliseconds = null)
    {
        var deadline = Deadline(upload, milliseconds);
        var elapsed = Stopwatch.StartNew();
        using var output = new Collected(process.StandardOutput);
        using var error = new Collected(process.StandardError);
        var timedOut = false;
        var refusal = string.Empty;
        try
        {
            Wait(process, milliseconds: deadline);
        }
        catch (TimeoutException failed) when (process.HasExited)
        {
            timedOut = true;
            refusal = failed.Message;
        }
        finally
        {
            var drain = Shortened("SWITCHBOARD_RELEASE_DRAIN_MS", DrainMilliseconds);
            if (deadline != Timeout.Infinite) drain = (int)Math.Min(drain, Math.Max(0, deadline - elapsed.ElapsedMilliseconds));
            Task.WhenAny(Task.WhenAll(output.End, error.End), Task.Delay(drain)).GetAwaiter().GetResult();
            // Dispose closes each read end and cancels any read that has not ended. Text already collected
            // stays available; no continuation can hold this invocation waiting for a surviving writer.
            output.Dispose();
            error.Dispose();
        }
        return (timedOut ? -1 : process.ExitCode, output.Text, error.Text + refusal);
    }

    private sealed class Collected : IDisposable
    {
        private readonly StreamReader reader;
        private readonly StringBuilder text = new();
        private readonly CancellationTokenSource stopped = new();
        private bool disposed;
        public Task End { get; }
        public string Text { get { lock (text) return text.ToString(); } }

        public Collected(StreamReader reader)
        {
            this.reader = reader;
            End = Read();
        }

        private async Task Read()
        {
            var buffer = new char[4096];
            try
            {
                while (await reader.ReadAsync(buffer.AsMemory(), stopped.Token) is > 0 and var count)
                {
                    lock (text) text.Append(buffer, 0, count);
                }
            }
            catch (Exception ended) when (ended is OperationCanceledException or IOException or ObjectDisposedException)
            {
                // Capture was abandoned at its bound, or the pipe closed while it was being read.
            }
        }

        public void Dispose()
        {
            if (disposed) return;
            disposed = true;
            stopped.Cancel();
            reader.Dispose();
            // The read still owns its token while cancellation is observed. Release it when that read ends.
            _ = End.ContinueWith(_ => stopped.Dispose(), TaskScheduler.Default);
        }
    }

    public static ProcessStartInfo Prepare(ProcessStartInfo start, bool forGitHub = false)
    {
        start.Environment.Remove("CI");
        foreach (var name in new[] { "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY" })
        {
            start.Environment.Remove(name);
        }
        if (!forGitHub)
        {
            start.Environment.Remove("GH_TOKEN");
            start.Environment.Remove("GITHUB_TOKEN");
        }
        return start;
    }
}
