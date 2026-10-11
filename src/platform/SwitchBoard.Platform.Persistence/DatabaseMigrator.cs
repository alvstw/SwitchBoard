using Microsoft.EntityFrameworkCore;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Platform.Persistence;

/// <summary>
/// Brings the store up to date: the platform's tables by their migrations, and then every other owner's. It
/// applies migrations and does nothing else of its own: it reads, links, and writes no entry of the audit
/// trail. A store is made with the trail's chain in it, and every entry it ever holds was written with its
/// link.
/// </summary>
public sealed class DatabaseMigrator(
    SwitchBoardDbContext dbContext,
    SwitchBoardStorage storage,
    IEnumerable<IStoreMigration> owners) : IDatabaseMigrator
{
    /// <summary>The table in which a program that applies migrations says that it is doing so.</summary>
    public const string LockTable = "__EFMigrationsLock";

    /// <summary>
    /// How long bringing the store up to date may take before it is given up on. It takes well under a second.
    /// What makes it wait is another program doing the same, or the mark of one that was stopped while doing it.
    /// </summary>
    public TimeSpan GivenUpAfter { get; init; } = TimeSpan.FromSeconds(30);

    public async Task<IReadOnlyList<string>> MigrateAsync(CancellationToken cancellationToken)
    {
        storage.EnsureProtectedDirectory();

        using var givingUp = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        givingUp.CancelAfter(GivenUpAfter);
        var applied = new List<string>();
        try
        {
            var pending = (await dbContext.Database.GetPendingMigrationsAsync(givingUp.Token)).ToArray();

            // Only when there is something to apply. Applying takes a lock in the store, and a program stopped
            // while it holds one leaves it behind: every command brings the store up to date first, so a lock
            // taken every time would be left behind sooner or later, and everything after it would wait.
            if (pending.Length > 0)
            {
                await dbContext.Database.MigrateAsync(givingUp.Token);
                applied.AddRange(pending);
            }

            // Then every other owner's tables, one owner after another: they are all in the one file.
            foreach (var owner in owners)
            {
                applied.AddRange(await owner.MigrateAsync(givingUp.Token));
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Said in words, and with what to do: waiting for ever with no word is the worst this could do.
            throw new TimeoutException(
                $"The store at {storage.DatabasePath} was not brought up to date within {GivenUpAfter.TotalSeconds:0} seconds. "
                + "Another program may be doing it now: try again. If none is, one was stopped while doing it and left its mark, "
                + $"the row in the table {LockTable}, which has to be deleted by the account that owns the store before anything of SwitchBoard can start.");
        }
        finally
        {
            // Whatever happened: what was made is the owner's alone.
            storage.ProtectDatabaseFiles();
        }

        return applied;
    }
}
