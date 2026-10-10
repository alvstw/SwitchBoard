using Microsoft.Extensions.Options;
using SwitchBoard.Persistence;
using SwitchBoard.Persistence.Storage;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>Secures the data directory and, when enabled, migrates the database before the API starts listening.</summary>
internal sealed class DatabaseInitializer(
    IServiceScopeFactory scopeFactory,
    SwitchBoardStorage storage,
    IOptions<DaemonOptions> options,
    ILogger<DatabaseInitializer> logger) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        storage.EnsureProtectedDirectory();
        if (!options.Value.MigrateDatabaseOnStartup)
        {
            return;
        }

        await using var scope = scopeFactory.CreateAsyncScope();
        var applied = await scope.ServiceProvider.GetRequiredService<DatabaseMigrator>().MigrateAsync(cancellationToken);
        if (applied.Count > 0)
        {
            logger.LogInformation("Applied {Count} database migration(s) in {DataDirectory}.", applied.Count, storage.DataDirectory);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
