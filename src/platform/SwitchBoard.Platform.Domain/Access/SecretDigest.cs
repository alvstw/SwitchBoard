using System.Security.Cryptography;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// The only form in which a token secret is ever stored: a SHA-256 digest. Secrets are 256 random bits, so a fast
/// digest is sufficient; there is no low-entropy input to stretch.
/// </summary>
public sealed class SecretDigest : IEquatable<SecretDigest>
{
    public const int Length = SHA256.HashSizeInBytes;

    private readonly byte[] _hash;

    private SecretDigest(byte[] hash) => _hash = hash;

    /// <summary>Wraps a digest computed here or read back from the store. A wrong length is a defect, not input.</summary>
    public static SecretDigest FromBytes(ReadOnlySpan<byte> hash)
    {
        if (hash.Length != Length)
        {
            throw new ArgumentException($"A secret digest must be exactly {Length} bytes.", nameof(hash));
        }

        return new SecretDigest(hash.ToArray());
    }

    public byte[] ToArray() => (byte[])_hash.Clone();

    // SECURITY INVARIANT: digests are compared in constant time so response timing never leaks how much of a
    // presented secret was correct.
    public bool Equals(SecretDigest? other) =>
        other is not null && CryptographicOperations.FixedTimeEquals(_hash, other._hash);

    public override bool Equals(object? obj) => Equals(obj as SecretDigest);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_hash);
        return hash.ToHashCode();
    }

    public override string ToString() => "[digest]";
}
