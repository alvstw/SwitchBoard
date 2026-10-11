using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace SwitchBoard.Network.Persistence;

/// <summary>Lets the EF Core tools build the model when generating migrations. It never opens this database.</summary>
internal sealed class NetworkDbContextFactory : IDesignTimeDbContextFactory<NetworkDbContext>
{
    public NetworkDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<NetworkDbContext>()
            .UseSqlite(
                "Data Source=switchboard.design-time.db",
                sqlite => sqlite.MigrationsHistoryTable(NetworkDbContext.MigrationsHistoryTable))
            .Options;
        return new NetworkDbContext(options);
    }
}
