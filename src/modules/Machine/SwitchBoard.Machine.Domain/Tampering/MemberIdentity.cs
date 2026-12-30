using System.Buffers;
using System.Globalization;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Stable, bounded, visible identity of a watched-set member.
/// </summary>
public sealed record MemberIdentity : IComparable<MemberIdentity>
{
    private MemberIdentity(string value) => Value = value;

    public string Value { get; }

    public int CompareTo(MemberIdentity? other) => string.CompareOrdinal(Value, other?.Value);

    public static Result<MemberIdentity> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > TamperingLimits.MaxIdentityLength)
        {
            return new InvalidValueError(
                $"A member's identity must be between 1 and {TamperingLimits.MaxIdentityLength} characters.",
                nameof(value));
        }

        if (value.Trim().Length != value.Length || !IsShownAsItIs(value))
        {
            return new InvalidValueError(
                "A member's identity must not begin or end with a space, and must not contain control characters, characters that are not shown, or half a character.",
                nameof(value));
        }

        return new MemberIdentity(value);
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Redacts member identity from accidental logging or exception formatting.
    public override string ToString() => "a member's identity";

    private static bool IsShownAsItIs(string value)
    {
        for (var index = 0; index < value.Length; index++)
        {
            if (Rune.DecodeFromUtf16(value.AsSpan(index), out var rune, out var used) != OperationStatus.Done)
            {
                return false;
            }

            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
                or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator
                or UnicodeCategory.ParagraphSeparator)
            {
                return false;
            }

            index += used - 1;
        }

        return true;
    }
}

/// <summary>
/// One watched-set member: its identity, SHA-256 fingerprint, and optional display-only detail.
/// </summary>
public sealed record WatchedMember(MemberIdentity Identity, Fingerprint Fingerprint, string? Detail = null)
{
    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Redacts member identity, fingerprint, and detail from accidental logging or exception formatting.
    public override string ToString() => "a member of a watched set";
}
