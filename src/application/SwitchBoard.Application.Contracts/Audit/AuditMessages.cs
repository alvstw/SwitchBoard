using SwitchBoard.Application.Contracts.Messaging;

namespace SwitchBoard.Application.Contracts.Audit;

/// <summary>Reads the most recent control audit entries, newest first.</summary>
public sealed record GetRecentControlAudit(int Limit) : IQuery<IReadOnlyList<ControlAuditEntryDto>>;
