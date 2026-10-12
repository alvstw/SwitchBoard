using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace SwitchBoard.Machine.Persistence;

/// <summary>Lets the EF Core tools build the model when generating migrations. It never opens this database.</summary>
internal sealed class MachineDbContextFactory : IDesignTimeDbContextFactory<MachineDbContext>
{
    public MachineDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<MachineDbContext>()
            .UseSqlite(
                "Data Source=switchboard.design-time.db",
                sqlite => sqlite.MigrationsHistoryTable(MachineDbContext.MigrationsHistoryTable))
            .Options;
        return new MachineDbContext(options);
    }
}
