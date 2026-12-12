using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// SHA-256 fingerprint (64 lowercase hexadecimal characters) of watched member facts or a baseline digest.
/// </summary>
public sealed record Fingerprint
{
    private Fingerprint(string value) => Value = value;

    public string Value { get; }

    public static Result<Fingerprint> Create(string? value) =>
        value is not null && IsDigest(value)
            ? new Fingerprint(value)
            : new InvalidValueError(
                $"A fingerprint is a SHA-256: {TamperingLimits.DigestLength} lowercase hexadecimal characters.",
                nameof(value));

    public static Fingerprint Of(ReadOnlySpan<byte> facts) =>
        new(Convert.ToHexStringLower(SHA256.HashData(facts)));

    public static bool IsDigest(string? value) =>
        value is { Length: TamperingLimits.DigestLength }
        && value.All(static character => char.IsAsciiDigit(character) || character is >= 'a' and <= 'f');

    public override string ToString() => Value;
}
