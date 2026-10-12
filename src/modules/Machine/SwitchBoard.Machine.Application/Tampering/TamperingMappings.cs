using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Application.Tampering;

internal static class TamperingMappings
{
    // SECURITY INVARIANT: what a set comes to against the baseline, and whether it is verified, are the model's,
    // and are answered as the model has them. Nothing here works either out again: a set the model says was not
    // read, or is unverified, is never answered as approved.
    public static TamperingDto ToDto(this MachineBaseline baseline, Inventory inventory) =>
        new(
            inventory.AsOf,
            inventory.Digest,
            baseline.ApprovedAt,
            [.. baseline.Compare(inventory).Select(ToDto)]);

    private static WatchedSetDto ToDto(SetComparison comparison) =>
        new(
            comparison.Reading.Set,
            comparison.State,
            comparison.Reading.Source,
            comparison.Reading.At,
            comparison.Reading.Detail,
            comparison.Reading.NotReadBecause,
            comparison.Reading.Verified,
            comparison.Reading.VerifiedOn?.ToString(),
            [.. comparison.Reading.Members.Select(member => new MemberDto(member.Identity.Value, member.Fingerprint.Value))],
            comparison.Approval.TryGetValue(out var approval)
                ? new SetApprovalDto(approval.At, approval.By.Value, approval.On.TryGetValue(out var on) ? on.ToString() : null)
                : null,
            [.. comparison.Changes.Select(change => new MemberChangeDto(change.Kind, change.Identity.Value, change.Approved?.Value, change.Now?.Value))],
            comparison.WithNewMacOS);
}
