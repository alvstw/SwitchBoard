using System.Globalization;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// A version of macOS as a person writes it and as macOS says it: 27, 27.0, or 27.0.1. What is left off the end
/// is kept as left off, because it means different things in different places: in the version a Mac runs it is
/// zero, and at the upper end of <see cref="VerifiedVersions"/> it is "whatever comes there".
/// </summary>
public sealed record MacOSVersion
{
    /// <summary>The largest number any part may be. No version of macOS comes near it.</summary>
    public const int MaxPart = 9999;

    private MacOSVersion(int major, int? minor, int? patch)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
    }

    public int Major { get; }

    public int? Minor { get; }

    public int? Patch { get; }

    /// <summary>
    /// Takes one to three numbers with points between them, and nothing else: no sign, no space, no letter, no
    /// fourth number. What macOS says of itself is input like anything else it says.
    /// </summary>
    public static Result<MacOSVersion, Error> Create(string? value)
    {
        var parts = value?.Split('.') ?? [];
        if (parts.Length is < 1 or > 3)
        {
            return new InvalidValueError("A version of macOS is one to three numbers with points between them, as in 27.0.1.");
        }

        var numbers = new int?[3];
        for (var index = 0; index < parts.Length; index++)
        {
            if (parts[index].Length is < 1 or > 4 || !parts[index].All(char.IsAsciiDigit))
            {
                return new InvalidValueError($"Each part of a version of macOS is a number from 0 to {MaxPart}, written in digits and nothing else.");
            }

            numbers[index] = int.Parse(parts[index], NumberStyles.None, CultureInfo.InvariantCulture);
        }

        return new MacOSVersion(numbers[0]!.Value, numbers[1], numbers[2]);
    }

    public override string ToString() => string.Join(
        '.',
        new[] { Major, Minor, Patch }.Where(part => part is not null).Select(part => part!.Value.ToString(CultureInfo.InvariantCulture)));
}
