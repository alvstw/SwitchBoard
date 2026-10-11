using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace SwitchBoard.Platform.Persistence;

/// <summary>Lets the EF Core tools build the model when generating migrations. It never opens this database.</summary>
internal sealed class SwitchBoardDbContextFactory : IDesignTimeDbContextFactory<SwitchBoardDbContext>
{
    public SwitchBoardDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<SwitchBoardDbContext>()
            .UseSqlite("Data Source=switchboard.design-time.db")
            .Options;
        return new SwitchBoardDbContext(options);
    }
}
