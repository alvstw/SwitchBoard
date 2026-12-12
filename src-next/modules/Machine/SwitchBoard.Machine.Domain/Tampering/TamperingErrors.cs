using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What is on this Mac now does not match the inventory digest the operator observed before approving.
/// </summary>
public sealed record InventoryNotAsSeenError(string? Detail = null)
    : Error(
        ErrorCode.InventoryNotAsSeen,
        "What is on this Mac is not what was looked at: the watched sets were read again since, and differ. Look again, and approve what is there then.",
        Detail);

/// <summary>
/// No watched set could be read, so an approval would approve nothing.
/// </summary>
public sealed record NothingReadToApproveError(string? Detail = null)
    : Error(
        ErrorCode.NothingReadToApprove,
        "No watched set could be read, so there is nothing to approve. Each set says why it was not read.",
        Detail);

/// <summary>
/// Stored or supplied baseline data failed domain validation invariants.
/// </summary>
public sealed record InvalidBaselineError(string Message, string? Detail = null)
    : Error(ErrorCode.ValidationFailed, Message, Detail);
