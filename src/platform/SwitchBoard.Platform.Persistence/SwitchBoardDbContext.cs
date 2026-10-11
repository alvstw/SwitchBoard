using Microsoft.EntityFrameworkCore;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;
using SwitchBoard.Platform.Persistence.Conversions;

namespace SwitchBoard.Platform.Persistence;

public sealed class SwitchBoardDbContext(DbContextOptions<SwitchBoardDbContext> options) : DbContext(options)
{
    public DbSet<AccessToken> AccessTokens => Set<AccessToken>();

    public DbSet<ControlAuditEntry> ControlAuditEntries => Set<ControlAuditEntry>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<UnixMillisecondsConverter>();
        configurationBuilder.Properties<AccessTokenId>().HaveConversion<AccessTokenIdConverter>();
        configurationBuilder.Properties<ControlAuditEntryId>().HaveConversion<ControlAuditEntryIdConverter>();
        configurationBuilder.Properties<AccessTokenName>().HaveConversion<AccessTokenNameConverter>();
        configurationBuilder.Properties<SecretDigest>().HaveConversion<SecretDigestConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(SwitchBoardDbContext).Assembly);
        modelBuilder.UseSnakeCaseColumnNames();
    }
}
