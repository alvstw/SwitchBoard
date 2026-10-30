using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// What chains an entry of the audit trail to the one before it: a SHA-256 over the link of the entry before
/// and over this entry's own number and content. Every entry carries one. An entry that was changed no longer
/// matches its link, and one that was taken out, put in, or moved leaves a link that does not follow.
/// </summary>
/// <remarks>
/// What the chain does not protect against: whoever can write the store can also make every link again after
/// the one they changed, and the trail then verifies. The chain shows a change made by something that did not
/// do that, and it shows an entry that was removed or put in another order. Nothing outside the store vouches
/// for the newest link. An anchor outside the daemon's reach would close that; it is designed with the root
/// broker, and it is not built.
/// </remarks>
public sealed class AuditLink : IEquatable<AuditLink>
{
    public const int Length = SHA256.HashSizeInBytes;

    /// <summary>
    /// The encoding's own number, hashed between the link before and the entry. A link made by this encoding
    /// is then never the link another encoding would make of the same entry.
    /// </summary>
    private const byte LegacyEncodingVersion = 1;
    private const byte CorrelatedEncodingVersion = 2;

    private const byte Absent = 0;
    private const byte Present = 1;

    /// <summary>What an entry within the trail's limits comes to at most is far below this, so it is hashed without leaving the stack.</summary>
    private const int OnTheStack = 1024;

    private readonly byte[] _bytes;

    private AuditLink(byte[] bytes) => _bytes = bytes;

    /// <summary>
    /// What the first entry of all is linked to, there being no entry before it: thirty-two zero bytes. An entry
    /// that follows one which carries no link is linked to it as well.
    /// </summary>
    public static AuditLink Origin { get; } = new(new byte[Length]);

    /// <summary>Takes a link as it was stored. Anything that is not exactly thirty-two bytes is no link.</summary>
    public static Result<AuditLink, Error> Create(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length != Length)
        {
            return new InvalidValueError($"An audit link is exactly {Length} bytes; {bytes.Length} were given.");
        }

        return new AuditLink(bytes.ToArray());
    }

    /// <summary>The link of the entry that follows this one in the trail.</summary>
    /// <param name="sequence">The number the store gave that entry: its place in the trail.</param>
    /// <param name="content">What that entry says.</param>
    // SECURITY INVARIANT: this is the one place that says what a link is made of, and it never changes for
    // entries that exist: a different encoding would make every trail that was ever recorded look tampered
    // with. A test holds it to an answer worked out by hand.
    //
    //   link = SHA-256( link of the entry before, 32 bytes
    //                   1 byte, the encoding's number: 0x01
    //                   the entry's number in the trail                        number
    //                   id                                                     identifier
    //                   occurred at, milliseconds since the Unix epoch, UTC    number
    //                   actor kind                                             number
    //                   actor token id                                         optional identifier
    //                   actor name                                             text
    //                   action                                                 number
    //                   target                                                 text
    //                   previous value                                         optional text
    //                   requested value                                        optional text
    //                   outcome                                                number
    //                   reason                                                 optional text )
    //
    //   number      8 bytes, big-endian, two's complement
    //   identifier  16 bytes, in the order its text is written in
    //   text        its length in bytes as 4 bytes, big-endian, then its UTF-8. A half of a surrogate pair is
    //               encoded as U+FFFD, which is what the store makes of it
    //   optional    1 byte: 0x00 when there is none, and nothing more; 0x01 when there is one, then the value
    //
    // Every field has a fixed place and says its own length, so no two different entries encode to the same
    // bytes: text cannot run into the field after it, and nothing is not the same as an empty text.
    public AuditLink Then(long sequence, in AuditEntryContent content)
    {
        // SECURITY INVARIANT: v1 bytes stay unchanged. Only v2 appends the optional correlation after
        // every old field in its old order; unknown versions and incoherent correlation are never v1.
        if (!content.HasReadableEncoding())
        {
            throw new ArgumentException("The audit entry's encoding or correlation cannot be read.", nameof(content));
        }

        var size = checked(Length + 1 + Size(content)
            + (content.EncodingVersion == CorrelatedEncodingVersion ? 2 + (content.RequestId is null ? 0 : 32) : 0));
        byte[]? rented = null;
        Span<byte> encoded = size <= OnTheStack ? stackalloc byte[OnTheStack] : (rented = ArrayPool<byte>.Shared.Rent(size));
        try
        {
            _bytes.CopyTo(encoded);
            encoded[Length] = content.EncodingVersion == LegacyEncodingVersion ? LegacyEncodingVersion : CorrelatedEncodingVersion;
            var written = Length + 1;

            written += Number(encoded[written..], sequence);
            written += Identifier(encoded[written..], content.Id);
            written += Number(encoded[written..], content.OccurredAt);
            written += Number(encoded[written..], content.ActorKind);
            written += Optional(encoded[written..], content.ActorTokenId);
            written += Text(encoded[written..], content.ActorName);
            written += Number(encoded[written..], content.Action);
            written += Text(encoded[written..], content.Target);
            written += Optional(encoded[written..], content.PreviousValue);
            written += Optional(encoded[written..], content.RequestedValue);
            written += Number(encoded[written..], content.Outcome);
            written += Optional(encoded[written..], content.Reason);
            if (content.EncodingVersion == CorrelatedEncodingVersion)
            {
                written += Optional(encoded[written..], content.RequestId);
                written += Optional(encoded[written..], content.OperationId);
            }

            return new AuditLink(SHA256.HashData(encoded[..written]));
        }
        finally
        {
            if (rented is not null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    public byte[] ToArray() => (byte[])_bytes.Clone();

    // A link is no secret: it stands in the store beside the entry. It is compared as the bytes it is.
    public bool Equals(AuditLink? other) => other is not null && _bytes.AsSpan().SequenceEqual(other._bytes);

    public override bool Equals(object? obj) => Equals(obj as AuditLink);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }

    /// <summary>The link as sixty-four hexadecimal digits, in lower case.</summary>
    public override string ToString() => Convert.ToHexStringLower(_bytes);

    private static int Size(in AuditEntryContent content) => checked(
        sizeof(long) + 16 + sizeof(long) + sizeof(long)
        + 1 + (content.ActorTokenId is null ? 0 : 16)
        + Size(content.ActorName)
        + sizeof(long)
        + Size(content.Target)
        + 1 + (content.PreviousValue is null ? 0 : Size(content.PreviousValue))
        + 1 + (content.RequestedValue is null ? 0 : Size(content.RequestedValue))
        + sizeof(long)
        + 1 + (content.Reason is null ? 0 : Size(content.Reason)));

    private static int Size(string text) => checked(sizeof(int) + Encoding.UTF8.GetByteCount(text));

    private static int Number(Span<byte> to, long number)
    {
        BinaryPrimitives.WriteInt64BigEndian(to, number);
        return sizeof(long);
    }

    private static int Identifier(Span<byte> to, Guid identifier)
    {
        if (!identifier.TryWriteBytes(to, bigEndian: true, out var written))
        {
            throw new InvalidOperationException("An identifier did not fit where its size had been left for it.");
        }

        return written;
    }

    private static int Text(Span<byte> to, string text)
    {
        var length = Encoding.UTF8.GetBytes(text, to[sizeof(int)..]);
        BinaryPrimitives.WriteInt32BigEndian(to, length);
        return sizeof(int) + length;
    }

    private static int Optional(Span<byte> to, Guid? identifier)
    {
        if (identifier is not { } present)
        {
            to[0] = Absent;
            return 1;
        }

        to[0] = Present;
        return 1 + Identifier(to[1..], present);
    }

    private static int Optional(Span<byte> to, string? text)
    {
        if (text is null)
        {
            to[0] = Absent;
            return 1;
        }

        to[0] = Present;
        return 1 + Text(to[1..], text);
    }
}
