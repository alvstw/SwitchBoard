using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Persistence.Configurations;

internal sealed class ControlAuditEntryConfiguration : IEntityTypeConfiguration<ControlAuditEntry>
{
    internal const string SequenceColumn = "Sequence";
    internal const string LinkColumn = "Link";

    // The table and its columns as the store names them, for the statements the repository writes itself.
    internal const string Table = "control_audit_entries";
    internal const string Sequence = "sequence";
    internal const string OccurredAt = "occurred_at";
    internal const string Link = "link";

    /// <summary>
    /// The index of the entries' numbers. Whatever asks for an entry by its number, or for the entries in their
    /// order, goes through it.
    /// </summary>
    internal const string SequenceIndex = "IX_control_audit_entries_sequence";

    /// <summary>
    /// Everything of an entry that its link is made over besides its number, in the order a row of it is read
    /// in: the fields in the order <see cref="AuditEntryContent"/> has them.
    /// </summary>
    internal const string Content =
        $"id, {OccurredAt}, actor_kind, actor_token_id, actor_name, action, target, previous_value, requested_value, outcome, reason, request_id, operation_id, encoding_version";

    public void Configure(EntityTypeBuilder<ControlAuditEntry> builder)
    {
        // What the trail adds to an entry, its number and its link, the table holds to what each can be: a
        // column of this store takes anything it is given unless the table says otherwise. Both are still read
        // as input, because whoever can write the file can write around the table as well.
        builder.ToTable(
            Table,
            table =>
            {
                table.HasCheckConstraint(
                    "CK_control_audit_entries_sequence_is_a_number",
                    $"typeof({Sequence}) = 'integer' AND {Sequence} >= 1");
                table.HasCheckConstraint(
                    "CK_control_audit_entries_link_is_a_link",
                    $"typeof({Link}) = 'blob' AND length({Link}) = {AuditLink.Length}");
            });

        // The key is the entry's own identity, which the model makes from the clock it is handed. The store
        // generates no key, of this table or of any.
        builder.HasKey(entry => entry.Id);
        builder.Property(entry => entry.Id).ValueGeneratedNever();
        builder.Property(entry => entry.OccurredAt).IsRequired();
        builder.Property(entry => entry.ActorName).HasMaxLength(ControlAuditConsts.MaxActorNameLength).IsRequired();
        builder.Property(entry => entry.Target).HasMaxLength(ControlAuditConsts.MaxTargetLength).IsRequired();
        builder.Property(entry => entry.PreviousValue).HasMaxLength(ControlAuditConsts.MaxValueLength);
        builder.Property(entry => entry.RequestedValue).HasMaxLength(ControlAuditConsts.MaxValueLength);
        builder.Property(entry => entry.Reason).HasMaxLength(ControlAuditConsts.MaxReasonLength);
        builder.Property(entry => entry.EncodingVersion).HasDefaultValue(1).ValueGeneratedNever().IsRequired();

        // The entry's number: its place in the trail. The trail's order is the order entries were appended in,
        // and instants can tie within a millisecond, so the trail is sorted by this and not by the instant. It
        // is the trail's and not the entry's own, and it is a number and no key: the step that appends gives
        // it, one more than the last number given, and the store generates nothing. No two entries bear the
        // same one.
        builder.Property<long>(SequenceColumn).ValueGeneratedNever().IsRequired();
        builder.HasIndex(SequenceColumn).IsUnique().HasDatabaseName(SequenceIndex);

        // The link that chains the entry to the one before it. Like the number it is the trail's and not the
        // entry's own: it is made when the entry is appended, from the number it is given, and written with
        // it. It is required from the migration that makes the table, so no store holds an entry without one.
        builder.Property<byte[]>(LinkColumn).HasMaxLength(AuditLink.Length).IsRequired();
    }
}
