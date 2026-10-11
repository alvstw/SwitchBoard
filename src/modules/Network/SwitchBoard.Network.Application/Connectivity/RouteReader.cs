using Microsoft.Extensions.Logging;
using SwitchBoard.Network.Abstractions.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Application.Connectivity;

/// <summary>
/// Decides when this Mac's routes are read again, and nothing else: once as it starts, and then every thirty
/// seconds, whatever the recovery mode. Asking the source, holding it to its deadline, and what the rules make
/// of its answer are the record's. This is only the part that waits.
/// </summary>
internal sealed class RouteReader(RouteRecord record, TimeProvider time, ILogger<RouteReader> logger) : IRouteReader
{
    /// <summary>
    /// How long it waits between two readings. A route that a lease brings arrives when nobody is looking, so
    /// the table is read far more often than a person changes a setting; reading it asks nobody and sends
    /// nothing. It is one wait on one timer: nothing wakes in between, and a reading that failed is not tried
    /// again sooner.
    /// </summary>
    internal static readonly TimeSpan Every = TimeSpan.FromSeconds(RouteConsts.ReadEverySeconds);

    public async Task RunAsync(CancellationToken stopping)
    {
        try
        {
            while (true)
            {
                stopping.ThrowIfCancellationRequested();
                await ReadAsync(stopping);
                await Task.Delay(Every, time, stopping);
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            // Stopped, as asked.
        }
    }

    // The record answers for a source that fails or does not come back, and does not throw for either. Whatever
    // else is the matter with a reading must not end the run, and so not the program that hosts it. Only the
    // kind of failure is written: no line of the log may hold something that was read.
    private async Task ReadAsync(CancellationToken stopping)
    {
        try
        {
            await record.RefreshAsync(stopping);
        }
        catch (Exception failed) when (failed is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError(
                "This Mac's routes were not read, for a reason that is a defect ({Kind}). It is tried again in {Seconds} seconds.",
                failed.GetType().Name,
                Every.TotalSeconds);
        }
    }
}
