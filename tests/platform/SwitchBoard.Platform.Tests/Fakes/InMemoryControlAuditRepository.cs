using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Internal.Audit;

namespace SwitchBoard.Platform.Tests.Fakes;

internal sealed class InMemoryControlAuditRepository : IControlAuditRepository
{
    /// <summary>The entries the trail holds, oldest first.</summary>
    public List<ControlAuditEntry> Entries { get; } = [];

    /// <summary>The token each append was called with, to prove audit writes cannot be cancelled by a caller.</summary>
    public List<CancellationToken> AppendTokens { get; } = [];

    /// <summary>How many entries have been dropped since the trail began, as the store's numbering would say it.</summary>
    public long Dropped { get; private set; }

    /// <summary>How often the trail was asked to trim itself.</summary>
    public int Trims { get; private set; }

    /// <summary>What a trim is answered with while the store is to refuse it.</summary>
    public Error? Refusal { get; set; }

    /// <summary>How often the trail was walked.</summary>
    public int Walks { get; private set; }

    /// <summary>What a walk along the trail finds. Unless a test says otherwise, that every entry held follows.</summary>
    public AuditTrailIntegrity? Found { get; set; }

    /// <summary>What a walk is answered with while the store is to refuse it.</summary>
    public Error? WalkRefusal { get; set; }

    public Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken)
    {
        Entries.Add(entry);
        AppendTokens.Add(cancellationToken);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<ControlAuditEntry>>(
            [.. Entries.AsEnumerable().Reverse().Take(limit)]);

    public Task<AuditTrailExtent> GetExtentAsync(CancellationToken cancellationToken) =>
        Task.FromResult(new AuditTrailExtent(Dropped + Entries.Count, Dropped, Entries.Count > 0 ? Entries[0].OccurredAt : null));

    // As the store does it: what the trail reaches to and how many of its oldest are outside the window are
    // read, the model decides, and that many go from the front.
    public async Task<Result<long, Error>> TrimAsync(AuditRetention retention, DateTimeOffset now, CancellationToken cancellationToken)
    {
        Trims++;
        cancellationToken.ThrowIfCancellationRequested();
        if (Refusal is not null)
        {
            return Refusal;
        }

        var windowStart = retention.WindowStartsAt(now);
        var trim = retention.Decide(await GetExtentAsync(cancellationToken), Entries.TakeWhile(entry => entry.OccurredAt < windowStart).Count());

        Entries.RemoveRange(0, (int)trim.Count);
        Dropped = trim.DroppedAfter;
        return trim.Count;
    }

    public Task<Result<AuditTrailIntegrity, Error>> VerifyAsync(CancellationToken cancellationToken)
    {
        Walks++;
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(WalkRefusal is null
            ? Result.Success<AuditTrailIntegrity, Error>(Found ?? new AuditTrailIntegrity(Entries.Count, null))
            : Result.Failure<AuditTrailIntegrity, Error>(WalkRefusal));
    }
}
