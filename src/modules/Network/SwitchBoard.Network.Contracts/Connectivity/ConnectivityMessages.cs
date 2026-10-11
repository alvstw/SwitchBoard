using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// Reads what the monitor knows now: the diagnosis, every signal behind it, and the changes of diagnosis it
/// remembers, each with the evidence it was made from.
/// </summary>
public sealed record GetNetworkWatch : IQuery<NetworkWatchDto>;

/// <summary>
/// Reads what this Mac's own route table, its gateway's neighbour entry, and the lease of its primary link said
/// when they were last read: every check as a finding, in order, or not told, the gateway as it is seen now, and
/// the changes that are remembered. It is answered from memory; nothing is read for the question.
/// </summary>
public sealed record GetRoutes : IQuery<RoutesDto>;

/// <summary>Reads the recovery mode as it is stored, which is the one place it is kept.</summary>
public sealed record GetRecoveryMode : IQuery<RecoveryModeDto>;

/// <summary>
/// Sets how far the monitor goes when it finds a fault. Answers with the mode as it is stored afterwards. Setting
/// the mode it already has changes nothing, and is still recorded as asked.
/// </summary>
public sealed record SetRecoveryMode(RecoveryMode Mode, ActorDto Actor)
    : ICommand<RecoveryModeDto>, IControlCommand
{
    /// <summary>What the audit trail names as the thing this was aimed at.</summary>
    public const string Target = "recovery mode";

    ControlActionKind IControlCommand.ActionKind => ControlActionKind.SetRecoveryMode;

    string IControlCommand.AuditTarget => Target;

    string? IControlCommand.AuditRequestedValue => Mode.ToString();
}
