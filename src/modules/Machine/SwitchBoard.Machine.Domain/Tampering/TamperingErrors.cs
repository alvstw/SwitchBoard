using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What is on this Mac now is not what whoever approves was shown: the sets were read again since, and something
/// was found that was not there, or is no longer there.
/// </summary>
public sealed record InventoryNotAsSeenError()
    : BusinessRuleError("What is on this Mac is not what was looked at: the watched sets were read again since, and differ. Look again, and approve what is there then.");

/// <summary>No watched set could be read, so an approval would approve nothing.</summary>
public sealed record NothingReadToApproveError()
    : BusinessRuleError("No watched set could be read, so there is nothing to approve. Each set says why it was not read.");
