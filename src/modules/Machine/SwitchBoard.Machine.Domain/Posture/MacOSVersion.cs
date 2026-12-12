using System.Globalization;
using SwitchBoard.Kernel;

namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// A version of macOS as reported or verified: <c>27</c>, <c>27.0</c>, or <c>27.0.1</c>.
/// </summary>
public sealed record MacOSVersion
{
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

    public static Result<MacOSVersion> Create(string? value)
    {
        var parts = value?.Split('.') ?? [];
        if (parts.Length is < 1 or > 3)
        {
            return new InvalidValueError(
                "A version of macOS is one to three numbers with points between them, as in 27.0.1.",
                nameof(value));
        }

        var major = 0;
        int? minor = null;
        int? patch = null;

        for (var index = 0; index < parts.Length; index++)
        {
            if (parts[index].Length is < 1 or > 4 || !parts[index].All(char.IsAsciiDigit))
            {
                return new InvalidValueError(
                    $"Each part of a version of macOS is a number from 0 to {MaxPart}, written in digits and nothing else.",
                    nameof(value));
            }

            var parsed = int.Parse(parts[index], NumberStyles.None, CultureInfo.InvariantCulture);
            if (index == 0)
            {
                major = parsed;
            }
            else if (index == 1)
            {
                minor = parsed;
            }
            else
            {
                patch = parsed;
            }
        }

        return new MacOSVersion(major, minor, patch);
    }

    public override string ToString() => (Minor, Patch) switch
    {
        (null, null) => Major.ToString(CultureInfo.InvariantCulture),
        ({ } minor, null) => string.Create(CultureInfo.InvariantCulture, $"{Major}.{minor}"),
        ({ } minor, { } patch) => string.Create(CultureInfo.InvariantCulture, $"{Major}.{minor}.{patch}"),
        (null, { } patch) => string.Create(CultureInfo.InvariantCulture, $"{Major}.0.{patch}"),
    };
}
