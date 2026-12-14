using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// UUIDv7 identity of a <see cref="ControlAuditEntry"/> aggregate.
/// </summary>
public readonly record struct ControlAuditEntryId
{
    public Guid Value { get; }

    private ControlAuditEntryId(Guid value) => Value = value;

    public static ControlAuditEntryId New(TimeProvider clock) => new(EntityId.NewGuidV7(clock));

    public static Result<ControlAuditEntryId> Create(Guid value) =>
        value == Guid.Empty
            ? new InvalidValueError("ControlAuditEntryId must not be empty.", nameof(value))
            : new ControlAuditEntryId(value);

    public override string ToString() => Value.ToString("D");
}

/// <summary>
/// 64-character lowercase hexadecimal SHA-256 chain digest.
/// </summary>
public sealed record AuditDigest
{
    public static readonly AuditDigest Genesis = new(AuditLimits.GenesisPreviousDigestHex);

    public string Value { get; }

    private AuditDigest(string value) => Value = value;

    public static Result<AuditDigest> Create(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length != AuditLimits.DigestHexLength)
        {
            return new InvalidValueError("Audit digest must be 64 lowercase hex characters.", nameof(raw));
        }

        foreach (var ch in raw)
        {
            if (ch is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return new InvalidValueError("Audit digest must be lowercase hexadecimal.", nameof(raw));
            }
        }

        return new AuditDigest(raw);
    }

    public override string ToString() => Value;
}

/// <summary>
/// Immutable chained audit aggregate entry verified against a monotonic Root anchor.
/// </summary>
// SECURITY INVARIANT: PRES-AUDIT-CHAIN
// Every audit entry binds sequence, UTC timestamp, actor, action, target, outcome, and previous digest via SHA-256.
public sealed class ControlAuditEntry
{
    public ControlAuditEntryId Id { get; }

    public long Sequence { get; }

    public DateTimeOffset OccurredAtUtc { get; }

    public string Actor { get; }

    public ControlActionKind ActionKind { get; }

    public string Target { get; }

    public bool Succeeded { get; }

    public string? Detail { get; }

    public AuditDigest PreviousDigest { get; }

    public AuditDigest EntryDigest { get; }

    private ControlAuditEntry(
        ControlAuditEntryId id,
        long sequence,
        DateTimeOffset occurredAtUtc,
        string actor,
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail,
        AuditDigest previousDigest,
        AuditDigest entryDigest)
    {
        Id = id;
        Sequence = sequence;
        OccurredAtUtc = occurredAtUtc;
        Actor = actor;
        ActionKind = actionKind;
        Target = target;
        Succeeded = succeeded;
        Detail = detail;
        PreviousDigest = previousDigest;
        EntryDigest = entryDigest;
    }

    public static Result<ControlAuditEntry> Record(
        long sequence,
        string actor,
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        AuditDigest previousDigest,
        TimeProvider clock,
        string? detail = null)
    {
        ArgumentNullException.ThrowIfNull(previousDigest);
        ArgumentNullException.ThrowIfNull(clock);

        if (sequence < 1)
        {
            return new InvalidValueError("Audit sequence must be >= 1.", nameof(sequence));
        }

        if (string.IsNullOrWhiteSpace(actor) || actor.Length > AuditLimits.MaxActorLength || actor.Any(char.IsControl))
        {
            return new InvalidValueError($"Audit actor must be 1..{AuditLimits.MaxActorLength} printable chars.", nameof(actor));
        }

        if (!Enum.IsDefined(actionKind))
        {
            return new InvalidValueError("Unknown control action kind.", nameof(actionKind));
        }

        if (string.IsNullOrWhiteSpace(target) || target.Length > AuditLimits.MaxTargetLength || target.Any(char.IsControl))
        {
            return new InvalidValueError($"Audit target must be 1..{AuditLimits.MaxTargetLength} printable chars.", nameof(target));
        }

        if (detail is not null && (detail.Length > AuditLimits.MaxDetailLength || detail.Any(char.IsControl)))
        {
            return new InvalidValueError($"Audit detail must be printable and at most {AuditLimits.MaxDetailLength} chars.", nameof(detail));
        }

        var now = clock.GetUtcNow();
        var id = ControlAuditEntryId.New(clock);
        var digest = ComputeDigest(id, sequence, now, actor, actionKind, target, succeeded, detail, previousDigest);
        return new ControlAuditEntry(id, sequence, now, actor, actionKind, target, succeeded, detail, previousDigest, digest);
    }

    /// <summary>
    /// Rehydrates a stored audit row without recomputing <paramref name="entryDigest"/> so
    /// <see cref="VerifyDigest"/> detects any tampering on persisted rows.
    /// </summary>
    public static Result<ControlAuditEntry> Rehydrate(
        ControlAuditEntryId id,
        long sequence,
        DateTimeOffset occurredAtUtc,
        string actor,
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail,
        AuditDigest previousDigest,
        AuditDigest entryDigest)
    {
        ArgumentNullException.ThrowIfNull(previousDigest);
        ArgumentNullException.ThrowIfNull(entryDigest);

        if (id.Value == Guid.Empty)
        {
            return new InvalidValueError("Audit entry id must not be empty.", nameof(id));
        }

        if (sequence < 1)
        {
            return new InvalidValueError("Audit sequence must be >= 1.", nameof(sequence));
        }

        if (occurredAtUtc.Offset != TimeSpan.Zero)
        {
            return new InvalidValueError("Audit timestamp must be UTC.", nameof(occurredAtUtc));
        }

        if (string.IsNullOrWhiteSpace(actor) || actor.Length > AuditLimits.MaxActorLength || actor.Any(char.IsControl))
        {
            return new InvalidValueError($"Audit actor must be 1..{AuditLimits.MaxActorLength} printable chars.", nameof(actor));
        }

        if (!Enum.IsDefined(actionKind))
        {
            return new InvalidValueError("Unknown control action kind.", nameof(actionKind));
        }

        if (string.IsNullOrWhiteSpace(target) || target.Length > AuditLimits.MaxTargetLength || target.Any(char.IsControl))
        {
            return new InvalidValueError($"Audit target must be 1..{AuditLimits.MaxTargetLength} printable chars.", nameof(target));
        }

        if (detail is not null && (detail.Length > AuditLimits.MaxDetailLength || detail.Any(char.IsControl)))
        {
            return new InvalidValueError($"Audit detail must be printable and at most {AuditLimits.MaxDetailLength} chars.", nameof(detail));
        }

        return new ControlAuditEntry(
            id,
            sequence,
            occurredAtUtc,
            actor,
            actionKind,
            target,
            succeeded,
            detail,
            previousDigest,
            entryDigest);
    }

    public bool VerifyDigest()
    {
        var expected = ComputeDigest(Id, Sequence, OccurredAtUtc, Actor, ActionKind, Target, Succeeded, Detail, PreviousDigest);
        return string.Equals(expected.Value, EntryDigest.Value, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: PRES-AUDIT-CHAIN
    // Length-prefixed binary framing prevents delimiter ambiguity, distinguishes null vs empty detail,
    // and commits exact 100 ns UtcTicks matching durable store precision.
    private static AuditDigest ComputeDigest(
        ControlAuditEntryId id,
        long sequence,
        DateTimeOffset occurredAtUtc,
        string actor,
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail,
        AuditDigest previousDigest)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> guidBytes = stackalloc byte[16];
        id.Value.TryWriteBytes(guidBytes, bigEndian: true, out _);
        hash.AppendData(guidBytes);
        WriteInt64(hash, sequence);
        WriteInt64(hash, occurredAtUtc.UtcTicks);
        WriteLengthPrefixedUtf8(hash, actor);
        WriteInt32(hash, (int)actionKind);
        WriteLengthPrefixedUtf8(hash, target);
        Span<byte> flags = [succeeded ? (byte)1 : (byte)0, detail is not null ? (byte)1 : (byte)0];
        hash.AppendData(flags);
        if (detail is not null)
        {
            WriteLengthPrefixedUtf8(hash, detail);
        }

        hash.AppendData(Convert.FromHexString(previousDigest.Value));
        return AuditDigest.Create(Convert.ToHexStringLower(hash.GetHashAndReset())).Value;
    }

    private static void WriteInt32(IncrementalHash hash, int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(buffer, value);
        hash.AppendData(buffer);
    }

    private static void WriteInt64(IncrementalHash hash, long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        hash.AppendData(buffer);
    }

    private static void WriteLengthPrefixedUtf8(IncrementalHash hash, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        WriteInt32(hash, bytes.Length);
        hash.AppendData(bytes);
    }
}
