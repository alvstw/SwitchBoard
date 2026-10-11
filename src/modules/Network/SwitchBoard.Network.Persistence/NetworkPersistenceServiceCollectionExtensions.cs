using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Persistence.Repositories;
using SwitchBoard.Platform.Abstractions.Storage;

namespace SwitchBoard.Network.Persistence;

public static class NetworkPersistenceServiceCollectionExtensions
{
    /// <summary>
    /// Registers what the network module stores. The platform says where the database is, through
    /// <see cref="IStorageLocation"/>, and brings these tables up to date with its own, through
    /// <see cref="IStoreMigration"/>. The location is read on first use, so hosts and tests can still override
    /// configuration after registration.
    /// </summary>
    public static IServiceCollection AddNetworkPersistence(this IServiceCollection services)
    {
        services.AddDbContext<NetworkDbContext>((provider, options) => options.UseSqlite(
            ConnectionTo(provider.GetRequiredService<IStorageLocation>()),
            sqlite => sqlite.MigrationsHistoryTable(NetworkDbContext.MigrationsHistoryTable)));

        services.AddScoped<IRecoveryPolicyRepository, EfRecoveryPolicyRepository>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IStoreMigration, NetworkStoreMigration>());

        return services;
    }

    /// <summary>
    /// How long a statement waits for the store when another program holds it. The monitor gives up on a
    /// reading of the mode after longer than this, so a reading ends by itself before it is given up on.
    /// </summary>
    internal const int WaitsSeconds = 5;

    private static string ConnectionTo(IStorageLocation storage) => new SqliteConnectionStringBuilder
    {
        DataSource = storage.DatabasePath,
        ForeignKeys = true,
        DefaultTimeout = WaitsSeconds,
    }.ToString();
}
