using Microsoft.EntityFrameworkCore;
using SwitchBoard.Machine.Persistence.Conversions;

namespace SwitchBoard.Machine.Persistence;

/// <summary>
/// The machine module's tables. They are in the same file as every other owner's, and this context sees none of
/// theirs: each owner maps its own tables and records its own migrations. The mappings here say what the tables
/// are, which is what the migrations are made from. The baseline is read and written by statements of its
/// repository's own, for the reasons given there.
/// </summary>
internal sealed class MachineDbContext(DbContextOptions<MachineDbContext> options) : DbContext(options)
{
    /// <summary>Where this module's migrations are recorded. A table of its own, so that no other owner's are taken for its.</summary>
    public const string MigrationsHistoryTable = "__EFMigrationsHistory_Machine";

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder) =>
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UnixMillisecondsConverter>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(MachineDbContext).Assembly);
}
