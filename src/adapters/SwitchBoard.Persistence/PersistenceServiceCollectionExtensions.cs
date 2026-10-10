using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Persistence.Repositories;
using SwitchBoard.Persistence.Storage;

namespace SwitchBoard.Persistence;

public static class PersistenceServiceCollectionExtensions
{
    /// <summary>
    /// Registers SQLite persistence. The host binds <see cref="StorageOptions"/>; the database location is
    /// resolved on first use so hosts and tests can still override configuration after registration.
    /// </summary>
    public static IServiceCollection AddSwitchBoardPersistence(this IServiceCollection services)
    {
        services.AddOptions<StorageOptions>();
        services.AddSingleton<SwitchBoardStorage>();
        services.AddDbContext<SwitchBoardDbContext>((provider, options) =>
            options.UseSqlite(provider.GetRequiredService<SwitchBoardStorage>().ConnectionString));

        services.AddScoped<IAccessTokenRepository, EfAccessTokenRepository>();
        services.AddScoped<IControlAuditRepository, EfControlAuditRepository>();
        services.AddScoped<DatabaseMigrator>();

        return services;
    }
}
