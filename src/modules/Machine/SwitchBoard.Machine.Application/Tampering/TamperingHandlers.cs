using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Platform.Abstractions.Audit;

namespace SwitchBoard.Machine.Application.Tampering;

public static class GetTamperingHandler
{
    public static async Task<Result<TamperingDto, Error>> Handle(
        GetTampering query,
        IInventoryRecord inventories,
        IBaselineRepository baselines,
        CancellationToken cancellation)
    {
        var inventory = await inventories.LatestAsync(cancellation);
        var baseline = await baselines.GetAsync(cancellation);
        return baseline.Map(held => held.ToDto(inventory));
    }
}

public static class ApproveMachineBaselineHandler
{
    /// <summary>What the audit trail records as the approval before, where there was none.</summary>
    public const string NeverApproved = "never";

    public static async Task<Result<TamperingDto, Error>> Handle(
        ApproveMachineBaseline command,
        ControlActionTrace trace,
        IInventoryRecord inventories,
        IBaselineRepository baselines,
        TimeProvider timeProvider,
        CancellationToken cancellation)
    {
        var by = Approver.Create(command.Actor.Name);
        if (!by.TryGetValue(out var approver, out var unnamed))
        {
            return trace.Complete(Result.Failure<TamperingDto, Error>(unnamed));
        }

        // What is there now is read there and then, and the approval is held against it: an approval takes what
        // is on this Mac as it approves, and only when that is what whoever approves was shown.
        var inventory = await inventories.ReadNowAsync(cancellation);
        var now = timeProvider.GetUtcNow();

        // Read, decided, and written as one step that nothing comes between, so that what this records as the
        // approval before is the one that was there.
        var approved = await baselines.ApproveAsync(
            baseline =>
            {
                trace.ObservePreviousValue(baseline.ApprovedAt is { } at ? at.ToString("O", CultureInfo.InvariantCulture) : NeverApproved);
                return baseline.Approve(inventory, command.Digest, approver, now)
                    .Map(approval => (approval, baseline.ToDto(inventory)));
            },
            cancellation);

        return trace.Complete(approved);
    }
}
