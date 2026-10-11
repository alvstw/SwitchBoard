using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// The short name of an account on this Mac, as macOS gives it. It is text this Mac said, and it ends up on a
/// terminal and on a page, so it is held to what a name can be made of: nothing that moves a cursor, hides
/// text, or turns it round.
/// </summary>
public sealed record AccountName : IComparable<AccountName>
{
    private AccountName(string value) => Value = value;

    public string Value { get; }

    // Ordinal: no culture may decide that two accounts are the same one.
    public int CompareTo(AccountName? other) => string.CompareOrdinal(Value, other?.Value);

    public static Result<AccountName, Error> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > PostureConsts.MaxAccountNameLength)
        {
            return new InvalidValueError($"An account's name must be between 1 and {PostureConsts.MaxAccountNameLength} characters.");
        }

        if (value.Any(IsNoPartOfAName))
        {
            return new InvalidValueError("An account's name must not contain spaces, control characters, or characters that are not shown.");
        }

        return new AccountName(value);
    }

    public override string ToString() => Value;

    private static bool IsNoPartOfAName(char character) => char.GetUnicodeCategory(character) is
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse
        or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
        or UnicodeCategory.SpaceSeparator;
}
