using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Internal.Audit;
using SwitchBoard.Platform.Persistence.Repositories;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Platform.Persistence;

public static class PersistenceServiceCollectionExtensions
{
    /// <summary>
    /// Registers SQLite persistence. The host binds <see cref="StorageOptions"/>; the database location is
    /// resolved on first use so hosts and tests can still override configuration after registration.
    /// </summary>
    public static IServiceCollection AddPlatformPersistence(this IServiceCollection services)
    {
        services.AddOptions<StorageOptions>();
        services.AddSingleton<SwitchBoardStorage>();
        services.AddSingleton<IStorageLocation>(provider => provider.GetRequiredService<SwitchBoardStorage>());
        services.AddDbContext<SwitchBoardDbContext>((provider, options) =>
            options.UseSqlite(provider.GetRequiredService<SwitchBoardStorage>().ConnectionString));

        services.AddScoped<IAccessTokenRepository, EfAccessTokenRepository>();
        services.AddScoped<IControlAuditRepository, EfControlAuditRepository>();
        services.AddScoped<IStoreJournal, StoreJournal>();
        services.AddScoped<DatabaseMigrator>();
        services.AddScoped<IDatabaseMigrator>(provider => provider.GetRequiredService<DatabaseMigrator>());

        return services;
    }
}
