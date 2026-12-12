using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Bounded data or definition version read from macOS (such as XProtect version).
/// </summary>
public sealed record DataVersion
{
    private DataVersion(string value) => Value = value;

    public string Value { get; }

    public static Result<DataVersion> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > PostureLimits.MaxVersionLength)
        {
            return new InvalidValueError(
                $"A version must be between 1 and {PostureLimits.MaxVersionLength} characters.",
                nameof(value));
        }

        if (!char.IsAsciiLetterOrDigit(value[0])
            || !value.All(static character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_' or '+'))
        {
            return new InvalidValueError(
                "A version begins with a letter or a digit and is made of letters, digits, points, hyphens, underscores, and plus signs.",
                nameof(value));
        }

        return new DataVersion(value);
    }

    public override string ToString() => Value;
}
