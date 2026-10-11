using Microsoft.Extensions.Options;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>Secures the data directory and, when enabled, migrates the database before the API starts listening.</summary>
internal sealed class DatabaseInitializer(
    IServiceScopeFactory scopeFactory,
    IStorageLocation storage,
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
        var applied = await scope.ServiceProvider.GetRequiredService<IDatabaseMigrator>().MigrateAsync(cancellationToken);
        if (applied.Count > 0)
        {
            logger.LogInformation("Applied {Count} database migration(s) in {DataDirectory}.", applied.Count, storage.DataDirectory);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
