using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace SwitchBoard.Platform.Persistence.Configurations;

/// <summary>
/// The one row that says where the chain ends: the last number an entry was given. It is the chain's newer
/// end, and the step that appends an entry writes it, with the entry. The number is kept here and not read
/// off the entries, so that it stays what it was when the trail holds none of them any more, and so that the
/// newest entries being taken out shows. A trail that was never appended to has no such row.
/// </summary>
internal sealed class StoredAuditChainEnd
{
    public int Id { get; set; }

    public long Sequence { get; set; }
}

/// <summary>The table that row is kept in, named once: the mapping and the statements that read and write it both go by these.</summary>
internal static class AuditChainEndTable
{
    public const string Name = "control_audit_chain_end";
    public const string Id = "id";
    public const string Sequence = "sequence";

    /// <summary>The one row there is.</summary>
    public const int OnlyRow = 1;
}

internal sealed class AuditChainEndConfiguration : IEntityTypeConfiguration<StoredAuditChainEnd>
{
    public void Configure(EntityTypeBuilder<StoredAuditChainEnd> builder)
    {
        // There is one end, and the table says so itself: a second row is refused by the store, whoever writes
        // it and however. So is what no entry could have been given as its number: a column of this store
        // takes anything it is given unless the table says otherwise.
        builder.ToTable(
            AuditChainEndTable.Name,
            table =>
            {
                table.HasCheckConstraint("CK_control_audit_chain_end_only_one", $"{AuditChainEndTable.Id} = {AuditChainEndTable.OnlyRow}");
                table.HasCheckConstraint(
                    "CK_control_audit_chain_end_sequence_is_a_number",
                    $"typeof({AuditChainEndTable.Sequence}) = 'integer' AND {AuditChainEndTable.Sequence} >= 1");
            });

        // The key is the constant: this is the one row, and not an entity among many.
        builder.HasKey(end => end.Id);
        builder.Property(end => end.Id).ValueGeneratedNever();
        builder.Property(end => end.Sequence).IsRequired();
    }
}
