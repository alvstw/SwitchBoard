using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Short name of a local macOS account, bounded and stripped of control or invisible characters.
/// </summary>
public sealed record AccountName : IComparable<AccountName>
{
    private AccountName(string value) => Value = value;

    public string Value { get; }

    public int CompareTo(AccountName? other) => string.CompareOrdinal(Value, other?.Value);

    public static Result<AccountName> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > PostureLimits.MaxAccountNameLength)
        {
            return new InvalidValueError(
                $"An account's name must be between 1 and {PostureLimits.MaxAccountNameLength} characters.",
                nameof(value));
        }

        if (value.Any(IsNoPartOfAName))
        {
            return new InvalidValueError(
                "An account's name must not contain spaces, control characters, or characters that are not shown.",
                nameof(value));
        }

        return new AccountName(value);
    }

    public override string ToString() => Value;

    private static bool IsNoPartOfAName(char character) => char.GetUnicodeCategory(character) is
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse
        or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
        or UnicodeCategory.SpaceSeparator;
}
