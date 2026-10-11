using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Internal.Audit;

/// <summary>
/// Where the audit trail is kept. An entry is appended and never changed. Only <see cref="TrimAsync"/> removes
/// any, and it removes only the oldest. Every entry is chained to the one before it by an
/// <see cref="AuditLink"/>, and <see cref="VerifyAsync"/> says whether the chain still holds.
/// </summary>
public interface IControlAuditRepository
{
    /// <summary>
    /// Appends an entry and links it to the one before, as one step that nothing else can write the trail
    /// during: the last number given and the newest link are read, the entry is given the next number, and its
    /// link is made from both and written with it. More than one program appends, and none of them links an
    /// entry to anything but the entry that stands before it, or gives it a number that was given before.
    /// </summary>
    Task AppendAsync(ControlAuditEntry entry, CancellationToken cancellationToken);

    /// <summary>Returns the most recent entries, newest first.</summary>
    Task<IReadOnlyList<ControlAuditEntry>> GetRecentAsync(int limit, CancellationToken cancellationToken);

    /// <summary>
    /// How far the trail reaches: how many entries were recorded, how many of those it has dropped, and when
    /// the oldest it still holds occurred. What it has dropped is known from the numbering of the entries,
    /// which the store keeps, so it is the same after a restart, and also when the trail holds nothing.
    /// </summary>
    Task<AuditTrailExtent> GetExtentAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Brings the trail within <paramref name="retention"/> as of <paramref name="now"/>: reads how far it
    /// reaches and how many of its oldest entries are outside the window, has the retention decide what goes,
    /// and drops that in one statement. The link of the last entry dropped is kept in the same step, so that
    /// the chain of what is left can still be verified from where it starts. Answers how many entries were
    /// dropped, which is none when the trail was within its limits; then nothing is written at all. It fails
    /// with a value, and not by throwing, when the store does not do what it is asked.
    /// </summary>
    /// <remarks>
    /// The caller can go away until what goes has been decided. After that the step is finished whatever the
    /// caller does.
    /// </remarks>
    Task<Result<long, Error>> TrimAsync(AuditRetention retention, DateTimeOffset now, CancellationToken cancellationToken);

    /// <summary>
    /// Walks the trail once, from the oldest entry it holds to the newest, and has the model make every link
    /// again: an <see cref="AuditChainWalk"/>, started from the link of the last entry the trail dropped.
    /// Answers that the trail is intact, or the first place where it is not. It only reads, one entry at a
    /// time, and what it reads it reads as input. It fails with a value, and not by throwing, when the store
    /// does not do what it is asked.
    /// </summary>
    Task<Result<AuditTrailIntegrity, Error>> VerifyAsync(CancellationToken cancellationToken);
}
