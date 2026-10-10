using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Domain.Audit;
using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Persistence.Configurations;

internal sealed class ControlAuditEntryConfiguration : IEntityTypeConfiguration<ControlAuditEntry>
{
    internal const string SequenceColumn = "Sequence";

    public void Configure(EntityTypeBuilder<ControlAuditEntry> builder)
    {
        builder.ToTable("control_audit_entries");

        // The trail's order is the order entries were appended. Instants can tie within a millisecond, so the
        // database assigns an ever-increasing sequence and the store sorts by that. It is a persistence detail:
        // the aggregate's identity stays its own id.
        builder.Property<long>(SequenceColumn).ValueGeneratedOnAdd();
        builder.HasKey(SequenceColumn);
        builder.Property(entry => entry.Id).ValueGeneratedNever();
        builder.HasIndex(entry => entry.Id).IsUnique();
        builder.Property(entry => entry.OccurredAt).IsRequired();
        builder.Property(entry => entry.ActorName).HasMaxLength(ControlAuditConsts.MaxActorNameLength).IsRequired();
        builder.Property(entry => entry.Target).HasMaxLength(ControlAuditConsts.MaxTargetLength).IsRequired();
        builder.Property(entry => entry.PreviousValue).HasMaxLength(ControlAuditConsts.MaxValueLength);
        builder.Property(entry => entry.RequestedValue).HasMaxLength(ControlAuditConsts.MaxValueLength);
        builder.Property(entry => entry.Reason).HasMaxLength(ControlAuditConsts.MaxReasonLength);
    }
}
