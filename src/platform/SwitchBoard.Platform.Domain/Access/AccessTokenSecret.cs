using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using CSharpFunctionalExtensions;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// The plaintext secret half of an access token. It exists only while a token is being issued and while a
/// presented token is being checked; it is never persisted.
/// </summary>
public sealed class AccessTokenSecret
{
    public const int Length = 32;

    private readonly byte[] _bytes;

    private AccessTokenSecret(byte[] bytes) => _bytes = bytes;

    public static AccessTokenSecret Generate() => new(RandomNumberGenerator.GetBytes(Length));

    public static Maybe<AccessTokenSecret> Decode(ReadOnlySpan<char> text)
    {
        if (text.Length != Base64Url.GetEncodedLength(Length))
        {
            return Maybe<AccessTokenSecret>.None;
        }

        // The status-returning decoder is used on purpose: the Try* overload throws on characters outside the
        // alphabet, and a malformed token from an unauthenticated caller must be a refusal, never an exception.
        var bytes = new byte[Length];
        var status = Base64Url.DecodeFromChars(text, bytes, out var consumed, out var written);
        if (status != OperationStatus.Done || consumed != text.Length || written != Length)
        {
            return Maybe<AccessTokenSecret>.None;
        }

        return new AccessTokenSecret(bytes);
    }

    public SecretDigest ComputeDigest() => SecretDigest.FromBytes(SHA256.HashData(_bytes));

    public string Encode() => Base64Url.EncodeToString(_bytes);

    // SECURITY INVARIANT: the plaintext never appears through ToString, so logging or interpolating a secret by
    // accident cannot disclose it. Encode() is the single deliberate way to reveal it.
    public override string ToString() => "[redacted]";
}
