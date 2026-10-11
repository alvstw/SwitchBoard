using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// The version something on this Mac says it has, kept as it is written: the malware definitions say 5300, and
/// another thing may say 1.2.3. It is text read from a file, so it is held to what a version is made of before
/// anything shows it.
/// </summary>
public sealed record DataVersion
{
    private DataVersion(string value) => Value = value;

    public string Value { get; }

    public static Result<DataVersion, Error> Create(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > PostureConsts.MaxVersionLength)
        {
            return new InvalidValueError($"A version must be between 1 and {PostureConsts.MaxVersionLength} characters.");
        }

        if (!char.IsAsciiLetterOrDigit(value[0]) || !value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '-' or '_' or '+'))
        {
            return new InvalidValueError("A version begins with a letter or a digit and is made of letters, digits, points, hyphens, underscores, and plus signs.");
        }

        return new DataVersion(value);
    }

    public override string ToString() => Value;
}
