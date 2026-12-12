using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;

namespace SwitchBoard.Machine.MacOS;

/// <summary>
/// Keep one scanner for the life of the daemon. Each source has an independent deadline and at most
/// one outstanding read, including reads that outlive the scan or the caller's cancellation.
/// </summary>
public sealed class BoundedPostureScanner
{
    private readonly TimeProvider _clock;
    private readonly TimeSpan _deadline;
    private readonly SourceRunner[] _runners;

    public BoundedPostureScanner(IEnumerable<IProtectionSource> sources, TimeProvider timeProvider, TimeSpan? perSourceDeadline = null)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _clock = timeProvider;
        _deadline = perSourceDeadline ?? MachinePostureFsm.PerSourceDeadline;
        if (_deadline <= TimeSpan.Zero || _deadline.TotalMilliseconds > uint.MaxValue - 1)
        {
            throw new ArgumentOutOfRangeException(nameof(perSourceDeadline));
        }

        var seen = new HashSet<Protection>();
        var runners = new List<SourceRunner>();
        foreach (var source in sources)
        {
            if (source is null || !Enum.IsDefined(source.Protection) || !seen.Add(source.Protection))
            {
                throw new ArgumentException("Each source must read one distinct, known protection.", nameof(sources));
            }

            runners.Add(new SourceRunner(source));
        }

        _runners = [.. runners];
    }

    public async Task<MachinePosture> ScanAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var atUtc = _clock.GetUtcNow();
        var readings = await Task.WhenAll(_runners.Select(runner => runner.RunAsync(atUtc, _deadline, _clock, cancellationToken)));
        return MachinePosture.From(atUtc, readings);
    }

    private sealed class SourceRunner(IProtectionSource source)
    {
        private int _busy;

        public async Task<PostureReading> RunAsync(DateTimeOffset atUtc, TimeSpan deadline, TimeProvider clock, CancellationToken cancellationToken)
        {
            // SECURITY INVARIANT: PRES-MACHINE-READERS
            // A deadline bounds the wait, not the native call. Only the worker releases its gate.
            if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0)
            {
                return Unread(atUtc, NotReadReason.NoAnswerInTime, "Previous read is still stalled.");
            }

            // Synchronous native calls can stall before returning a ValueTask. Keep them off both
            // the caller and the pool that runs timers and the rest of the daemon.
            var read = Task.Factory.StartNew(
                () => ReadAsync(atUtc, cancellationToken),
                CancellationToken.None,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default).Unwrap();

            try
            {
                return await read.WaitAsync(deadline, clock, cancellationToken);
            }
            catch (TimeoutException)
            {
                return Unread(atUtc, NotReadReason.NoAnswerInTime, "The source did not answer before its deadline.");
            }
        }

        private async Task<PostureReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken)
        {
            try
            {
                var reading = await source.ReadAsync(atUtc, cancellationToken);
                return reading?.Protection == source.Protection
                    ? reading
                    : Unread(atUtc, NotReadReason.Failed, "The source did not answer for its protection.");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception error)
            {
                // Contain late failures too. Neither exception text nor an earlier reading is evidence.
                return error switch
                {
                    TimeoutException or OperationCanceledException =>
                        Unread(atUtc, NotReadReason.NoAnswerInTime, "The source did not answer in time."),
                    _ when SourceReadings.IsReadFailure(error) =>
                        SourceReadings.Failure(error).NotRead(source.Protection, source.Source, atUtc),
                    _ => Unread(atUtc, NotReadReason.Failed, "Reading this protection failed."),
                };
            }
            finally
            {
                Volatile.Write(ref _busy, 0);
            }
        }

        private PostureReading Unread(DateTimeOffset atUtc, NotReadReason reason, string detail) =>
            PostureReading.NotRead(source.Protection, reason, source.Source, atUtc, detail);
    }
}
