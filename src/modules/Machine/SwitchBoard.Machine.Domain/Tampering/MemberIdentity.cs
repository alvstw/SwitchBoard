using System.Globalization;
using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What a member of a watched set is, in words that survive an update of the file it came from: a launch
/// item's label, its program's path, and who signed that program; a certificate's SHA-256 and the domain it is
/// trusted in. It is never what a file holds. It is text this Mac gave, and it ends up on a terminal and on a
/// page, so it is held to what can be shown as it is: nothing that moves a cursor, hides text, or turns it round.
/// </summary>
public sealed record MemberIdentity : IComparable<MemberIdentity>
{
    private MemberIdentity(string value) => Value = value;

    public string Value { get; }

    // Ordinal: no culture may decide that two members are the same one.
    public int CompareTo(MemberIdentity? other) => string.CompareOrdinal(Value, other?.Value);

    public static Result<MemberIdentity, Error> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > TamperingConsts.MaxIdentityLength)
        {
            return new InvalidValueError($"A member's identity must be between 1 and {TamperingConsts.MaxIdentityLength} characters.");
        }

        if (value.Trim().Length != value.Length || !IsShownAsItIs(value))
        {
            return new InvalidValueError(
                "A member's identity must not begin or end with a space, and must not contain control characters, characters that are not shown, or half a character.");
        }

        return new MemberIdentity(value);
    }

    // What a member is, is a map of this Mac's weak places. One that ends up in a log line or an exception says
    // that it is an identity, and never which; whoever shows it reads Value.
    public override string ToString() => "a member's identity";

    // A path may hold any letter of any script, and a letter outside the first plane is two halves that belong
    // together. Half of one alone is not text.
    private static bool IsShownAsItIs(string value)
    {
        for (var index = 0; index < value.Length; index++)
        {
            if (Rune.DecodeFromUtf16(value.AsSpan(index), out var rune, out var used) != System.Buffers.OperationStatus.Done)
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
