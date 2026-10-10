namespace SwitchBoard.Domain.Audit;

/// <summary>Append-only store of control audit entries.</summary>
public interface IControlAuditRepository
{
    Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken);

    /// <summary>Returns the most recent entries, newest first.</summary>
    Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken);
}
