using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Persistence.Repositories;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Machine.Persistence;

public static class MachinePersistenceServiceCollectionExtensions
{
    /// <summary>
    /// Registers what the machine module stores. The platform says where the database is, through
    /// <see cref="IStorageLocation"/>, and brings these tables up to date with its own, through
    /// <see cref="IStoreMigration"/>. The location is read on first use, so hosts and tests can still override
    /// configuration after registration.
    /// </summary>
    public static IServiceCollection AddMachinePersistence(this IServiceCollection services)
    {
        services.AddDbContext<MachineDbContext>((provider, options) => options.UseSqlite(
            ConnectionTo(provider.GetRequiredService<IStorageLocation>()),
            sqlite => sqlite.MigrationsHistoryTable(MachineDbContext.MigrationsHistoryTable)));

        services.AddScoped<IBaselineRepository, EfBaselineRepository>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IStoreMigration, MachineStoreMigration>());

        return services;
    }

    /// <summary>How long a statement waits for the store when another program holds it.</summary>
    internal const int WaitsSeconds = 5;

    private static string ConnectionTo(IStorageLocation storage) => new SqliteConnectionStringBuilder
    {
        DataSource = storage.DatabasePath,
        ForeignKeys = true,
        DefaultTimeout = WaitsSeconds,
    }.ToString();
}
