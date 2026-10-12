namespace SwitchBoard.Machine.Tests.Fakes;

/// <summary>
/// How many times something a fake does has happened, with a signal for when it has happened so many times. A
/// test waits on the signal, for what it is testing to have done it, and never on a count it reads again and
/// again.
/// </summary>
internal sealed class Counted
{
    private readonly Lock _gate = new();
    private readonly List<(int Times, TaskCompletionSource Reached)> _waiting = [];
    private int _count;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _count;
            }
        }
    }

    /// <summary>Counts it once more, and returns which time this is.</summary>
    public int Step()
    {
        List<TaskCompletionSource> reached;
        int count;
        lock (_gate)
        {
            count = ++_count;
            reached = [.. _waiting.Where(wait => wait.Times <= count).Select(wait => wait.Reached)];
            _waiting.RemoveAll(wait => wait.Times <= count);
        }

        foreach (var signal in reached)
        {
            signal.SetResult();
        }

        return count;
    }

    /// <summary>Done once it has happened this many times in all.</summary>
    public Task Reached(int times)
    {
        lock (_gate)
        {
            if (_count >= times)
            {
                return Task.CompletedTask;
            }

            var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _waiting.Add((times, reached));
            return reached.Task;
        }
    }
}
