using Microsoft.Extensions.Time.Testing;

namespace SwitchBoard.Machine.Tests.Fakes;

/// <summary>
/// A made-up clock that knows what is waiting on it. A test moves the clock only once what it is testing has
/// started the wait the move is meant to end: it asks the clock, and does not let some real time go by and
/// hope. A wait that is started after the clock was moved would end that much later, and on a machine that is
/// slow or busy that is what happens to a test that only sleeps.
/// </summary>
internal sealed class WatchedClock(DateTimeOffset start) : FakeTimeProvider(start)
{
    private readonly Lock _gate = new();
    private readonly List<Wait> _waiting = [];
    private readonly List<(Func<WatchedClock, bool> Holds, TaskCompletionSource Done)> _untils = [];

    /// <summary>
    /// Holds up whoever starts a wait of this length, for this long of real time, before the wait is on the
    /// clock. It stands for a machine that is slow at exactly the wrong moment.
    /// </summary>
    public (TimeSpan Length, TimeSpan HeldUpFor)? SlowToStart { get; init; }

    /// <summary>How many waits are on the clock now: started, and neither over nor given up.</summary>
    public int Waiting()
    {
        lock (_gate)
        {
            return _waiting.Count;
        }
    }

    /// <summary>How many waits of that length are on the clock now.</summary>
    public int Waiting(TimeSpan length)
    {
        lock (_gate)
        {
            return _waiting.Count(wait => wait.Length == length);
        }
    }

    /// <summary>
    /// Done once what it says of the waits on the clock holds: it is asked now, and again each time a wait begins,
    /// ends, or is set again. A test waits on this for what it is testing to be waiting, and never asks again and
    /// again.
    /// </summary>
    public Task Until(Func<WatchedClock, bool> holds)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_gate)
        {
            _untils.Add((holds, done));
        }

        Changed();
        return done.Task;
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        if (SlowToStart is { } slow && slow.Length == dueTime)
        {
            Thread.Sleep(slow.HeldUpFor);
        }

        // A wait that does not repeat is over when it is due; it is counted from the moment it is on the clock.
        var wait = new Wait(this, dueTime, Once(period));
        wait.Timer = base.CreateTimer(
            given =>
            {
                if (wait.Once)
                {
                    Over(wait);
                }

                callback(given);
            },
            state,
            dueTime,
            period);

        lock (_gate)
        {
            // One that was due at once is over already, and one that is never due is no wait.
            if (!wait.IsOver && dueTime != Timeout.InfiniteTimeSpan)
            {
                _waiting.Add(wait);
            }
        }

        Changed();
        return wait;
    }

    private static bool Once(TimeSpan period) => period == Timeout.InfiniteTimeSpan || period == TimeSpan.Zero;

    private void Over(Wait wait)
    {
        lock (_gate)
        {
            wait.IsOver = true;
            _waiting.Remove(wait);
        }

        Changed();
    }

    // Asked outside the gate: what a test asks takes it again.
    private void Changed()
    {
        List<(Func<WatchedClock, bool> Holds, TaskCompletionSource Done)> asked;
        lock (_gate)
        {
            asked = [.. _untils];
        }

        foreach (var until in asked.Where(until => until.Holds(this)))
        {
            lock (_gate)
            {
                _untils.Remove(until);
            }

            until.Done.TrySetResult();
        }
    }

    // A wait that is set again is a new wait of the new length, or none when it is set to never.
    private void SetAgain(Wait wait, TimeSpan dueTime, TimeSpan period)
    {
        lock (_gate)
        {
            _waiting.Remove(wait);
            wait.Length = dueTime;
            wait.Once = Once(period);
            wait.IsOver = dueTime == Timeout.InfiniteTimeSpan;
            if (!wait.IsOver)
            {
                _waiting.Add(wait);
            }
        }

        Changed();
    }

    private sealed class Wait(WatchedClock clock, TimeSpan length, bool once) : ITimer
    {
        public TimeSpan Length { get; set; } = length;

        public bool Once { get; set; } = once;

        public ITimer? Timer { get; set; }

        public bool IsOver { get; set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            clock.SetAgain(this, dueTime, period);
            return Timer!.Change(dueTime, period);
        }

        public void Dispose()
        {
            clock.Over(this);
            Timer?.Dispose();
        }

        public ValueTask DisposeAsync()
        {
            clock.Over(this);
            return Timer?.DisposeAsync() ?? ValueTask.CompletedTask;
        }
    }
}
