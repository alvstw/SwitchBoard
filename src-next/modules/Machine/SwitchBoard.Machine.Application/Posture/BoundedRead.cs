namespace SwitchBoard.Machine.Application.Posture;

/// <summary>One slot per source, kept for the lifetime of its host.</summary>
internal sealed class BoundedRead<T>(TimeProvider clock)
{
    private int _busy;

    public async Task<T> RunAsync(
        Func<CancellationToken, ValueTask<T>> read,
        Func<bool, T> unread,
        TimeSpan deadline,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // SECURITY INVARIANT: PRES-MACHINE-READERS
        // A synchronous read can stall before it returns a task. Only its worker releases the slot.
        if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0)
        {
            return unread(true);
        }

        using var timeout = new CancellationTokenSource(deadline, clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken);
        var token = linked.Token;
        var worker = Task.Factory.StartNew(async () =>
        {
            try
            {
                token.ThrowIfCancellationRequested();
                return await read(token);
            }
            catch (Exception error)
            {
                return unread(error is TimeoutException or OperationCanceledException);
            }
            finally
            {
                Volatile.Write(ref _busy, 0);
            }
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();

        try
        {
            var result = await worker.WaitAsync(token);
            token.ThrowIfCancellationRequested();
            return result;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return unread(true);
        }
    }
}
