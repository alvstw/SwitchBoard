using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Persistence.Configurations;

/// <summary>The table the recovery policy is kept in, named once: the mapping and the one statement that writes it both go by these.</summary>
internal static class RecoveryPolicyTable
{
    public const string Name = "network_recovery_policy";
    public const string Id = "id";
    public const string Mode = "mode";
    public const string ChangedAt = "changed_at";

    /// <summary>The numbers a mode can be read into. Which of them are modes is the model's to say, and changes with it.</summary>
    public const string SmallestMode = "-2147483648";
    public const string LargestMode = "2147483647";

    /// <summary>The instants a date can hold, in milliseconds since the Unix epoch.</summary>
    public const string EarliestInstant = "-62135596800000";
    public const string LatestInstant = "253402300799999";
}

internal sealed class RecoveryPolicyConfiguration : IEntityTypeConfiguration<RecoveryPolicy>
{
    public void Configure(EntityTypeBuilder<RecoveryPolicy> builder)
    {
        // There is one policy, and the table says so itself: a second row is refused by the store, whoever
        // writes it and however. So is a mode that is not a whole number that fits, and an instant that is
        // not a date: a column of this store takes anything it is given unless the table says otherwise.
        builder.ToTable(
            RecoveryPolicyTable.Name,
            table =>
            {
                table.HasCheckConstraint("CK_network_recovery_policy_only_one", $"{RecoveryPolicyTable.Id} = 1");
                table.HasCheckConstraint(
                    "CK_network_recovery_policy_mode_is_a_number",
                    $"typeof({RecoveryPolicyTable.Mode}) = 'integer' AND {RecoveryPolicyTable.Mode} BETWEEN {RecoveryPolicyTable.SmallestMode} AND {RecoveryPolicyTable.LargestMode}");
                table.HasCheckConstraint(
                    "CK_network_recovery_policy_changed_at_is_an_instant",
                    $"{RecoveryPolicyTable.ChangedAt} IS NULL OR (typeof({RecoveryPolicyTable.ChangedAt}) = 'integer' AND {RecoveryPolicyTable.ChangedAt} BETWEEN {RecoveryPolicyTable.EarliestInstant} AND {RecoveryPolicyTable.LatestInstant})");
            });
        builder.HasKey(policy => policy.Id);
        builder.Property(policy => policy.Id).HasColumnName(RecoveryPolicyTable.Id).ValueGeneratedNever();
        builder.Property(policy => policy.Mode).HasColumnName(RecoveryPolicyTable.Mode).IsRequired();
        builder.Property(policy => policy.ChangedAt).HasColumnName(RecoveryPolicyTable.ChangedAt);
        builder.Ignore(policy => policy.Effective);
    }
}
