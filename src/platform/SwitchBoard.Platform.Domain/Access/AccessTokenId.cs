namespace SwitchBoard.Platform.Domain.Access;

/// <summary>Identity of an access token. It is public: it appears in the bearer string and in audit records.</summary>
public readonly record struct AccessTokenId(Guid Value) : IComparable<AccessTokenId>
{
    private const string Format = "N";

    /// <summary>Creates a time-ordered identity so tokens sort by issue time.</summary>
    public static AccessTokenId New(DateTimeOffset now) => new(Guid.CreateVersion7(now));

    public static bool TryParse(ReadOnlySpan<char> text, out AccessTokenId id)
    {
        if (Guid.TryParseExact(text, Format, out var value) && value != Guid.Empty)
        {
            id = new AccessTokenId(value);
            return true;
        }

        id = default;
        return false;
    }

    public int CompareTo(AccessTokenId other) => Value.CompareTo(other.Value);

    public override string ToString() => Value.ToString(Format);
}
