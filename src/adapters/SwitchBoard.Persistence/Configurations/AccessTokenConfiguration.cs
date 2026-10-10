using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Shared.Access;

namespace SwitchBoard.Persistence.Configurations;

internal sealed class AccessTokenConfiguration : IEntityTypeConfiguration<AccessToken>
{
    public void Configure(EntityTypeBuilder<AccessToken> builder)
    {
        builder.ToTable("access_tokens");
        builder.HasKey(token => token.Id);
        builder.Property(token => token.Id).ValueGeneratedNever();
        builder.Property(token => token.Name).HasMaxLength(AccessTokenConsts.MaxNameLength).IsRequired();
        builder.Property(token => token.Permissions).IsRequired();
        builder.Property(token => token.SecretDigest).HasMaxLength(SecretDigest.Length).IsRequired();
        builder.Property(token => token.IssuedAt).IsRequired();
    }
}
