using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Persistence.Configurations;

/// <summary>
/// The one row that says where the chain of the entries the trail still holds starts: the number of the last
/// entry it dropped, and the link that entry carried. It is the chain's older end, and the trim that drops
/// entries writes it, in the step in which they go. A trail that has dropped nothing has no such row, and its
/// chain starts before its first entry. That the row is there says nothing more than what it holds.
/// </summary>
internal sealed class StoredAuditChainStart
{
    public int Id { get; set; }

    public long Sequence { get; set; }

    public byte[] Link { get; set; } = [];
}

/// <summary>The table that row is kept in, named once: the mapping and the statements that read and write it both go by these.</summary>
internal static class AuditChainStartTable
{
    public const string Name = "control_audit_chain_start";
    public const string Id = "id";
    public const string Sequence = "sequence";
    public const string Link = "link";

    /// <summary>The one row there is.</summary>
    public const int OnlyRow = 1;
}

internal sealed class AuditChainStartConfiguration : IEntityTypeConfiguration<StoredAuditChainStart>
{
    public void Configure(EntityTypeBuilder<StoredAuditChainStart> builder)
    {
        // There is one start, and the table says so itself: a second row is refused by the store, whoever
        // writes it and however. So is what no entry could have borne as its number, and a link that is not
        // thirty-two bytes: a column of this store takes anything it is given unless the table says otherwise.
        builder.ToTable(
            AuditChainStartTable.Name,
            table =>
            {
                table.HasCheckConstraint("CK_control_audit_chain_start_only_one", $"{AuditChainStartTable.Id} = {AuditChainStartTable.OnlyRow}");
                table.HasCheckConstraint(
                    "CK_control_audit_chain_start_sequence_is_a_number",
                    $"typeof({AuditChainStartTable.Sequence}) = 'integer' AND {AuditChainStartTable.Sequence} >= 1");
                table.HasCheckConstraint(
                    "CK_control_audit_chain_start_link_is_a_link",
                    $"typeof({AuditChainStartTable.Link}) = 'blob' AND length({AuditChainStartTable.Link}) = {AuditLink.Length}");
            });

        // The key is the constant: this is the one row, and not an entity among many.
        builder.HasKey(start => start.Id);
        builder.Property(start => start.Id).ValueGeneratedNever();
        builder.Property(start => start.Sequence).IsRequired();
        builder.Property(start => start.Link).HasMaxLength(AuditLink.Length).IsRequired();
    }
}
