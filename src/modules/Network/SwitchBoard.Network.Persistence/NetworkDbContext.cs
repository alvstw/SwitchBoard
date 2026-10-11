using Microsoft.EntityFrameworkCore;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Persistence.Conversions;

namespace SwitchBoard.Network.Persistence;

/// <summary>
/// The network module's tables. They are in the same file as every other owner's, and this context sees none
/// of theirs: each owner maps its own tables and records its own migrations. The mappings here say what the
/// tables are, which is what the migrations are made from. The one row there is today is read and written by
/// statements of its repository's own, for the reasons given there.
/// </summary>
internal sealed class NetworkDbContext(DbContextOptions<NetworkDbContext> options) : DbContext(options)
{
    /// <summary>Where this module's migrations are recorded. A table of its own, so that no other owner's are taken for its.</summary>
    public const string MigrationsHistoryTable = "__EFMigrationsHistory_Network";

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UnixMillisecondsConverter>();
        configurationBuilder.Properties<RecoveryPolicyId>().HaveConversion<RecoveryPolicyIdConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(NetworkDbContext).Assembly);
}
