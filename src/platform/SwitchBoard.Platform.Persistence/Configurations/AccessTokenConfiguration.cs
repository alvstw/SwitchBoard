using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Persistence.Configurations;

internal sealed class AccessTokenConfiguration : IEntityTypeConfiguration<AccessToken>
{
    // The table and three of its columns as the store names them, for the statements the repository writes itself.
    internal const string Table = "access_tokens";
    internal const string Id = "id";
    internal const string ExpiresAt = "expires_at";
    internal const string RevokedAt = "revoked_at";

    public void Configure(EntityTypeBuilder<AccessToken> builder)
    {
        builder.ToTable(Table);
        builder.HasKey(token => token.Id);
        builder.Property(token => token.Id).ValueGeneratedNever();
        builder.Property(token => token.Name).HasMaxLength(AccessTokenConsts.MaxNameLength).IsRequired();
        builder.Property(token => token.Permissions).IsRequired();
        builder.Property(token => token.SecretDigest).HasMaxLength(SecretDigest.Length).IsRequired();
        builder.Property(token => token.IssuedAt).IsRequired();
    }
}
