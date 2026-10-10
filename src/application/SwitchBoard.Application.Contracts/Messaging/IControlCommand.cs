using SwitchBoard.Application.Contracts.Audit;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Messaging;

/// <summary>
/// A command that changes something an operator cares about. Every such command names the actor behind it and
/// describes itself for the audit trail; the bus audits it on that description, whatever its outcome.
/// </summary>
public interface IControlCommand
{
    /// <summary>The party the host authenticated and on whose behalf it sends the command.</summary>
    ActorDto Actor { get; }

    ControlActionKind ActionKind { get; }

    /// <summary>What the action is aimed at, as the caller supplied it.</summary>
    string AuditTarget { get; }

    /// <summary>The value the caller asked for, as supplied. Never a secret.</summary>
    string? AuditRequestedValue { get; }
}
