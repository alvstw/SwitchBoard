using System.Globalization;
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

/// <summary>
/// The store holds more approved sets, or more approved members, than any baseline can. It was written around
/// SwitchBoard, and is not read as a baseline at all: part of what it holds is never taken for the whole of it.
/// </summary>
public sealed record BaselineNotWholeError()
    : UnavailableError("The store holds more approved sets or members than a baseline can, so it was written around SwitchBoard. It is not read: nothing in it is taken as approved, and no approval is written over it.");

/// <summary>
/// Another approval was written while this one read the watched sets: of two approvals at once, the slower is
/// refused, so that an approval of what was read earlier never takes the place of one of what was read later.
/// </summary>
public sealed record BaselineApprovedMeanwhileError()
    : BusinessRuleError("Another approval was written while this one read the watched sets, so this one is refused and nothing of it is stored. Look again, and approve what is there then.");

/// <summary>
/// More approvals wait for the watched sets to be read afresh than may wait at once. This one is refused before
/// anything is read for it, and nothing of it is stored.
/// </summary>
public sealed record TooManyWaitingForAReadingError(int Most)
    : UnavailableError(string.Create(
        CultureInfo.InvariantCulture,
        $"{Most} approvals are already waiting for the watched sets to be read afresh, which is as many as may wait at once, so this one is refused and nothing of it is stored. Approve again once they are done."));
