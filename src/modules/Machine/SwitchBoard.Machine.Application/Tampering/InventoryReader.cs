using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Abstractions.Tampering;
using SwitchBoard.Machine.Internal.Tampering;

namespace SwitchBoard.Machine.Application.Tampering;

/// <summary>
/// Decides when the watched sets are read again, and nothing else: once as it starts, and then every fifteen
/// minutes. Asking the sources, and holding each to its deadline, is the record's. This is only the part that
/// waits, and it never approves.
/// </summary>
internal sealed class InventoryReader(IInventoryRecord record, TimeProvider time, ILogger<InventoryReader> logger) : IInventoryReader
{
    /// <summary>
    /// How long it waits between two readings. Nothing it reads changes faster than a person installs something.
    /// It is one wait on one timer: nothing wakes in between, and a reading that failed is not tried again sooner.
    /// </summary>
    internal static readonly TimeSpan Every = TimeSpan.FromMinutes(15);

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
    // else is the matter with a reading must not end the run, and so not the program that hosts it.
    private async Task ReadAsync(CancellationToken stopping)
    {
        try
        {
            await record.ReadNowAsync(stopping);
        }
        catch (Exception failed) when (failed is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError("This Mac's watched sets were not read, for a reason that is a defect: {Failure}. They are read again in {Minutes} minutes.", failed.GetType().Name, Every.TotalMinutes);
        }
    }
}
