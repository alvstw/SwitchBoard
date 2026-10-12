using System.Security.Cryptography;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What a member is made of, as a SHA-256 in lowercase hexadecimal: of the facts that make a launch item what it
/// is, or of a file's bytes. A change shows as another fingerprint under the same identity, and nothing of what
/// was read is kept but this.
/// </summary>
public sealed record Fingerprint
{
    private Fingerprint(string value) => Value = value;

    public string Value { get; }

    public static Result<Fingerprint, Error> Create(string? value) => IsDigest(value)
        ? new Fingerprint(value!)
        : new InvalidValueError($"A fingerprint is a SHA-256: {TamperingConsts.DigestLength} lowercase hexadecimal characters.");

    /// <summary>The fingerprint of what was read: the SHA-256 of these bytes. The bytes themselves are not kept.</summary>
    public static Fingerprint Of(ReadOnlySpan<byte> facts) => new(Convert.ToHexStringLower(SHA256.HashData(facts)));

    /// <summary>Whether the text is a SHA-256 written as the module writes one: 64 characters, each a digit or a to f.</summary>
    public static bool IsDigest(string? value) =>
        value is { Length: TamperingConsts.DigestLength } && value.All(character => char.IsAsciiDigit(character) || character is >= 'a' and <= 'f');

    public override string ToString() => Value;
}
