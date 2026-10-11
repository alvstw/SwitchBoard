using CSharpFunctionalExtensions;
using Microsoft.Extensions.Logging;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application.Audit;

namespace SwitchBoard.Platform.Application.Storage;

/// <summary>Has the store trimmed, once. In the running program that is a <see cref="TrimStore"/> sent on the message bus.</summary>
internal delegate Task<Result<StoreTrimSummary, Error>> StoreTrimSender(CancellationToken cancellationToken);

/// <summary>
/// Decides when the store is seen to, and nothing else: once as it starts, and then once a day. Seeing to it is
/// two things in one step, on the one timer: the store is trimmed, and then the audit trail is verified as the
/// trim left it. What goes is the model's decision, and so is what a break is; removing and walking are their
/// handlers'. This is only the part that waits.
/// </summary>
internal sealed class StoreTrimmer(StoreTrimSender send, AuditIntegrityRefresher verify, TimeProvider time, ILogger<StoreTrimmer> logger) : IStoreTrimmer
{
    /// <summary>
    /// How long it waits between two trims. It is one wait on one timer: nothing wakes in between, and a trim
    /// that failed is not tried again sooner.
    /// </summary>
    internal static readonly TimeSpan Every = TimeSpan.FromDays(1);

    public async Task RunAsync(CancellationToken stopping)
    {
        try
        {
            while (true)
            {
                stopping.ThrowIfCancellationRequested();

                // A store that refuses the trim is not asked to be walked as well: what holds one holds the
                // other, and the step is said once and tried again the next day, whole.
                if (await TrimAsync(stopping))
                {
                    await VerifyAsync(stopping);
                }

                await Task.Delay(Every, time, stopping);
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            // Stopped, as asked.
        }
    }

    // A trim that does not succeed is said once and left for the next day's. Whatever is the matter with the
    // store must not end the run, and so not the program that hosts it.
    private async Task<bool> TrimAsync(CancellationToken stopping)
    {
        try
        {
            var trimmed = await send(stopping);
            if (trimmed.TryGetError(out var refused))
            {
                logger.LogWarning(
                    "The store was not trimmed, or not all of it: {Reason} It is tried again in {Hours} hours.",
                    refused.Message,
                    Every.TotalHours);
                return false;
            }

            return true;
        }
        catch (Exception failed) when (failed is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError(failed, "The store was not trimmed, for a reason that is a defect. It is tried again in {Hours} hours.", Every.TotalHours);
            return false;
        }
    }

    // SECURITY INVARIANT: verifying the trail never stops the program that hosts it. A trail that does not
    // verify is an answer, which its handler says and keeps. A walk that could not be made is said here, once,
    // and left for the next day's; what was found before stays what the trail answers with.
    private async Task VerifyAsync(CancellationToken stopping)
    {
        try
        {
            var verified = await verify(stopping);
            if (verified.TryGetError(out var refused))
            {
                logger.LogWarning(
                    "The audit trail was not verified: {Reason} It is tried again in {Hours} hours.",
                    refused.Message,
                    Every.TotalHours);
            }
        }
        catch (Exception failed) when (failed is not OperationCanceledException || !stopping.IsCancellationRequested)
        {
            logger.LogError(failed, "The audit trail was not verified, for a reason that is a defect. It is tried again in {Hours} hours.", Every.TotalHours);
        }
    }
}
