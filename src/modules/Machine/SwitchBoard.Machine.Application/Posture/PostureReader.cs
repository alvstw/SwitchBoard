using Microsoft.Extensions.Logging;
using SwitchBoard.Machine.Abstractions.Posture;

namespace SwitchBoard.Machine.Application.Posture;

/// <summary>
/// Decides when posture is read again, and nothing else: once as it starts, and then every fifteen minutes.
/// Asking the sources, and holding each to its deadline, is the record's. This is only the part that waits.
/// </summary>
internal sealed class PostureReader(PostureRecord record, TimeProvider time, ILogger<PostureReader> logger) : IPostureReader
{
    /// <summary>
    /// How long it waits between two readings. Nothing it reads changes faster than a person changes a setting.
    /// It is one wait on one timer: nothing wakes in between, and a reading that failed is not tried again
    /// sooner.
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
            await record.RefreshAsync(stopping);
        }
        catch (Exception failed) when (failed is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError(failed, "This Mac's posture was not read, for a reason that is a defect. It is tried again in {Minutes} minutes.", Every.TotalMinutes);
        }
    }
}
