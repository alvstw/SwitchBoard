using SwitchBoard.Domain.Audit;

namespace SwitchBoard.Application.Tests.Fakes;

internal sealed class InMemoryControlAuditRepository : IControlAuditRepository
{
    public List<ControlAuditEntry> Entries { get; } = [];

    /// <summary>The token each append was called with, to prove audit writes cannot be cancelled by a caller.</summary>
    public List<CancellationToken> AppendTokens { get; } = [];

    public Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken)
    {
        Entries.Add(entry);
        AppendTokens.Add(cancellationToken);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<ControlAuditEntry>>(
            [.. Entries.AsEnumerable().Reverse().Take(limit)]);
}
