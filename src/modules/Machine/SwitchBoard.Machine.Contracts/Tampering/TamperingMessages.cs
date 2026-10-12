using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Machine.Contracts.Tampering;

/// <summary>
/// Reads every watched set as it was last read, held against the baseline. It is answered from what is kept;
/// where nothing has been read yet, as in a command that runs and ends, the sets are read there and then.
/// </summary>
public sealed record GetTampering : IQuery<TamperingDto>;

/// <summary>
/// Approves what is on this Mac now, set by set, as its baseline. It names the digest of what whoever approves
/// was shown, and is refused when what is there now is not that. A set that could not be read keeps what was
/// approved of it before. Answers with every set held against the baseline as it is afterwards.
/// </summary>
/// <param name="Digest">The digest of the inventory that was looked at, as <see cref="TamperingDto.Digest"/> gave it.</param>
public sealed record ApproveMachineBaseline(string Digest, ActorDto Actor)
    : ICommand<TamperingDto>, IControlCommand
{
    /// <summary>What the audit trail names as the thing this was aimed at.</summary>
    public const string Target = "machine baseline";

    ControlActionKind IControlCommand.ActionKind => ControlActionKind.ApproveMachineBaseline;

    string IControlCommand.AuditTarget => Target;

    string? IControlCommand.AuditRequestedValue => Digest;
}
