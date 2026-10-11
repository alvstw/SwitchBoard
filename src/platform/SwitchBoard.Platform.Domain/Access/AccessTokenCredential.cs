using CSharpFunctionalExtensions;

namespace SwitchBoard.Platform.Domain.Access;

/// <summary>
/// What a caller presents to prove it holds a token: the token's public identity plus its secret, carried as
/// <c>sb_&lt;id&gt;_&lt;secret&gt;</c>.
/// </summary>
public sealed class AccessTokenCredential
{
    public const string Prefix = "sb";

    private const char Separator = '_';
    private const string Header = Prefix + "_";
    private const int IdLength = 32;

    // Upper bound on accepted input so a hostile caller cannot make parsing expensive.
    private const int MaxLength = 128;

    private AccessTokenCredential(AccessTokenId tokenId, AccessTokenSecret secret)
    {
        TokenId = tokenId;
        Secret = secret;
    }

    public AccessTokenId TokenId { get; }

    public AccessTokenSecret Secret { get; }

    /// <summary>Creates the credential for a token that is about to be issued.</summary>
    public static AccessTokenCredential Create(AccessTokenId tokenId) => new(tokenId, AccessTokenSecret.Generate());

    /// <summary>Reads a presented bearer string. Anything that is not exactly a credential yields nothing.</summary>
    public static Maybe<AccessTokenCredential> Parse(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength)
        {
            return Maybe<AccessTokenCredential>.None;
        }

        // Fixed layout: "sb_" + 32 hex id characters + "_" + secret. The secret is base64url, whose alphabet
        // includes the separator, so the text is cut by position rather than split.
        var remainder = text.AsSpan();
        if (!remainder.StartsWith(Header, StringComparison.Ordinal))
        {
            return Maybe<AccessTokenCredential>.None;
        }

        remainder = remainder[Header.Length..];
        if (remainder.Length <= IdLength + 1 || remainder[IdLength] != Separator)
        {
            return Maybe<AccessTokenCredential>.None;
        }

        if (!AccessTokenId.TryParse(remainder[..IdLength], out var tokenId))
        {
            return Maybe<AccessTokenCredential>.None;
        }

        return AccessTokenSecret.Decode(remainder[(IdLength + 1)..]).Map(secret => new AccessTokenCredential(tokenId, secret));
    }

    /// <summary>Renders the full bearer string. Call this exactly once, to hand the token to its owner.</summary>
    public string Reveal() => $"{Prefix}{Separator}{TokenId}{Separator}{Secret.Encode()}";

    public override string ToString() => $"{Prefix}{Separator}{TokenId}{Separator}{Secret}";
}
