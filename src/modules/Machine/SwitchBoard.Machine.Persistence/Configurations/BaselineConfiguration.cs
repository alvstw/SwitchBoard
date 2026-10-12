using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Persistence.Configurations;

/// <summary>
/// The tables the baseline is kept in, named once: the mappings and the statements that read and write them all
/// go by these. One row for each set that was approved, and one for each member that was approved of it. Each
/// row is keyed by an identity the model made as it approved.
/// </summary>
internal static class BaselineTables
{
    public const string Sets = "machine_baseline_set";
    public const string Members = "machine_baseline_member";

    public const string Id = "id";
    public const string SetId = "set_id";
    public const string WatchedSet = "watched_set";
    public const string ApprovedAt = "approved_at";
    public const string ApprovedBy = "approved_by";
    public const string ApprovedOn = "approved_on";
    public const string Identity = "identity";
    public const string Fingerprint = "fingerprint";

    /// <summary>The numbers a set can be read into. Which of them are sets is the model's to say, and changes with it.</summary>
    public const string SmallestSet = "-2147483648";
    public const string LargestSet = "2147483647";

    /// <summary>The instants a date can hold, in milliseconds since the Unix epoch.</summary>
    public const string EarliestInstant = "-62135596800000";
    public const string LatestInstant = "253402300799999";

    /// <summary>The length of a row's key in the store: a UUID, written with its hyphens.</summary>
    public const int IdLength = 36;

    /// <summary>The longest version of macOS kept: three parts of four digits and their dots, with room to spare.</summary>
    public const int MaxVersionLength = 32;

    /// <summary>The most bytes one character takes in the UTF-8 the store keeps its text in.</summary>
    public const int MostBytesInACharacter = 4;

    private const string Hex = "[0-9a-f]";

    /// <summary>
    /// A key as the model writes one: a UUID of version 7 and of the standard's variant, in lowercase
    /// hexadecimal with its hyphens.
    /// </summary>
    private static readonly string IdPattern =
        $"{Repeat(8)}-{Repeat(4)}-7{Repeat(3)}-[89ab]{Repeat(3)}-{Repeat(12)}";

    // SECURITY INVARIANT: a text is bounded whole. The store counts a text's characters only as far as its first
    // NUL, and counts a run of bytes that are no characters as one, so a bound on characters alone holds a short
    // head and lets any tail through. A text holds no NUL, and is bounded by its bytes as well as by its
    // characters: what is counted is then all there is, in the tables and in what is read from them.
    public static string Bounded(string column, int most) => string.Create(
        CultureInfo.InvariantCulture,
        $"typeof({column}) = 'text' AND length(CAST({column} AS BLOB)) BETWEEN 1 AND {most * MostBytesInACharacter} "
        + $"AND instr(CAST({column} AS BLOB), x'00') = 0 AND length({column}) BETWEEN 1 AND {most}");

    public static string IsInstant(string column) =>
        $"typeof({column}) = 'integer' AND {column} BETWEEN {EarliestInstant} AND {LatestInstant}";

    public static string IsSet(string column) =>
        $"typeof({column}) = 'integer' AND {column} BETWEEN {SmallestSet} AND {LargestSet}";

    // Every one of its bytes is one of the pattern's characters, so it holds no NUL and nothing past them.
    public static string IsId(string column) => string.Create(
        CultureInfo.InvariantCulture,
        $"typeof({column}) = 'text' AND length(CAST({column} AS BLOB)) = {IdLength} AND {column} GLOB '{IdPattern}'");

    public static string IsFingerprint(string column) => string.Create(
        CultureInfo.InvariantCulture,
        $"typeof({column}) = 'text' AND length(CAST({column} AS BLOB)) = {TamperingConsts.DigestLength} "
        + $"AND length({column}) = {TamperingConsts.DigestLength} AND {column} NOT GLOB '*[^0-9a-f]*'");

    private static string Repeat(int count) => string.Concat(Enumerable.Repeat(Hex, count));
}

/// <summary>An approved set as the table holds it. It says what the table is, and nothing reads or writes through it.</summary>
internal sealed class ApprovedSetRow
{
    public string Id { get; set; } = string.Empty;

    public int WatchedSet { get; set; }

    public DateTimeOffset ApprovedAt { get; set; }

    public string ApprovedBy { get; set; } = string.Empty;

    public string? ApprovedOn { get; set; }
}

/// <summary>An approved member as the table holds it. It says what the table is, and nothing reads or writes through it.</summary>
internal sealed class ApprovedMemberRow
{
    public string Id { get; set; } = string.Empty;

    public string SetId { get; set; } = string.Empty;

    public string Identity { get; set; } = string.Empty;

    public string Fingerprint { get; set; } = string.Empty;
}

internal sealed class ApprovedSetConfiguration : IEntityTypeConfiguration<ApprovedSetRow>
{
    public void Configure(EntityTypeBuilder<ApprovedSetRow> builder)
    {
        // A column of this store takes anything it is given unless the table says otherwise. So each says what
        // it holds, and a value of another kind, size, or shape is refused by the store, whoever writes it.
        builder.ToTable(
            BaselineTables.Sets,
            table =>
            {
                table.HasCheckConstraint("CK_machine_baseline_set_id_is_a_uuid", BaselineTables.IsId(BaselineTables.Id));
                table.HasCheckConstraint("CK_machine_baseline_set_watched_set_is_a_number", BaselineTables.IsSet(BaselineTables.WatchedSet));
                table.HasCheckConstraint("CK_machine_baseline_set_approved_at_is_an_instant", BaselineTables.IsInstant(BaselineTables.ApprovedAt));
                table.HasCheckConstraint(
                    "CK_machine_baseline_set_approved_by_is_a_name",
                    BaselineTables.Bounded(BaselineTables.ApprovedBy, TamperingConsts.MaxApproverLength));
                table.HasCheckConstraint(
                    "CK_machine_baseline_set_approved_on_is_a_version",
                    $"{BaselineTables.ApprovedOn} IS NULL OR ({BaselineTables.Bounded(BaselineTables.ApprovedOn, BaselineTables.MaxVersionLength)})");
            });
        builder.HasKey(set => set.Id);
        builder.Property(set => set.Id).HasColumnName(BaselineTables.Id).ValueGeneratedNever();
        builder.Property(set => set.WatchedSet).HasColumnName(BaselineTables.WatchedSet).IsRequired();

        // A set is approved once at a time: approving it again takes the place of the approval before.
        builder.HasIndex(set => set.WatchedSet).IsUnique();
        builder.Property(set => set.ApprovedAt).HasColumnName(BaselineTables.ApprovedAt).IsRequired();
        builder.Property(set => set.ApprovedBy).HasColumnName(BaselineTables.ApprovedBy).IsRequired();
        builder.Property(set => set.ApprovedOn).HasColumnName(BaselineTables.ApprovedOn);
    }
}

internal sealed class ApprovedMemberConfiguration : IEntityTypeConfiguration<ApprovedMemberRow>
{
    public void Configure(EntityTypeBuilder<ApprovedMemberRow> builder)
    {
        builder.ToTable(
            BaselineTables.Members,
            table =>
            {
                table.HasCheckConstraint("CK_machine_baseline_member_id_is_a_uuid", BaselineTables.IsId(BaselineTables.Id));
                table.HasCheckConstraint("CK_machine_baseline_member_set_id_is_a_uuid", BaselineTables.IsId(BaselineTables.SetId));
                table.HasCheckConstraint(
                    "CK_machine_baseline_member_identity_is_bounded",
                    BaselineTables.Bounded(BaselineTables.Identity, TamperingConsts.MaxIdentityLength));
                table.HasCheckConstraint("CK_machine_baseline_member_fingerprint_is_a_digest", BaselineTables.IsFingerprint(BaselineTables.Fingerprint));
            });
        builder.HasKey(member => member.Id);
        builder.Property(member => member.Id).HasColumnName(BaselineTables.Id).ValueGeneratedNever();
        builder.Property(member => member.SetId).HasColumnName(BaselineTables.SetId).IsRequired();
        builder.Property(member => member.Identity).HasColumnName(BaselineTables.Identity).IsRequired();
        builder.Property(member => member.Fingerprint).HasColumnName(BaselineTables.Fingerprint).IsRequired();

        // A member belongs to one approval of a set, and goes with it. One approval holds an identity once.
        builder.HasOne<ApprovedSetRow>().WithMany().HasForeignKey(member => member.SetId).OnDelete(DeleteBehavior.Cascade);
        builder.HasIndex(member => new { member.SetId, member.Identity }).IsUnique();
    }
}
