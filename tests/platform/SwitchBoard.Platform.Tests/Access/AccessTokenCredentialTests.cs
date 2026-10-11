using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Tests.Access;

public sealed class AccessTokenCredentialTests
{
    private static readonly AccessTokenId Id = AccessTokenId.New(new DateTimeOffset(2026, 10, 10, 8, 0, 0, TimeSpan.Zero));

    [Fact]
    public void A_revealed_credential_parses_back_to_the_same_token_and_secret()
    {
        var credential = AccessTokenCredential.Create(Id);

        var parsed = AccessTokenCredential.Parse(credential.Reveal());

        Assert.True(parsed.HasValue);
        Assert.Equal(Id, parsed.Value.TokenId);
        Assert.Equal(credential.Secret.ComputeDigest(), parsed.Value.Secret.ComputeDigest());
    }

    [Fact]
    public void Parsing_survives_secrets_that_contain_the_separator()
    {
        // Base64url uses '_' and '-', so many generated secrets contain the separator character.
        for (var attempt = 0; attempt < 500; attempt++)
        {
            var credential = AccessTokenCredential.Create(Id);

            var parsed = AccessTokenCredential.Parse(credential.Reveal());

            Assert.True(parsed.HasValue);
            Assert.Equal(credential.Secret.ComputeDigest(), parsed.Value.Secret.ComputeDigest());
        }
    }

    [Fact]
    public void Every_credential_gets_its_own_secret()
    {
        var first = AccessTokenCredential.Create(Id);
        var second = AccessTokenCredential.Create(Id);

        Assert.NotEqual(first.Secret.ComputeDigest(), second.Secret.ComputeDigest());
    }

    [Fact]
    public void Formatting_a_credential_or_secret_never_discloses_the_secret()
    {
        var credential = AccessTokenCredential.Create(Id);
        var secret = credential.Secret.Encode();

        Assert.DoesNotContain(secret, credential.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(secret, credential.Secret.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(secret, $"{credential} {credential.Secret} {credential.Secret.ComputeDigest()}", StringComparison.Ordinal);
    }

    [Fact]
    public void Text_that_is_not_a_credential_yields_nothing_and_never_throws()
    {
        // Cut by position: the secret itself may contain the separator.
        var valid = AccessTokenCredential.Create(Id).Reveal();
        var id = valid.Substring(3, 32);
        var secret = valid[36..];
        string?[] invalid =
        [
            null,
            string.Empty,
            "sb",
            "not-a-token",
            $"xx_{id}_{secret}",
            $"sb_{id}",
            $"sb_{id}_",
            $"sb_{id}-{secret}",
            $"sb_{id}_{secret}_extra",
            $"sb_{new string('0', 32)}_{secret}",
            $"sb_{id[..31]}_{secret}",
            $"sb_{id.ToUpperInvariant()}x_{secret}",
            $"sb_{id}_{secret[..^1]}",
            $"sb_{id}_{secret}A",
            $"sb_{id}_{new string('!', secret.Length)}",
            valid + new string('A', 200),
        ];

        Assert.All(invalid, text => Assert.True(AccessTokenCredential.Parse(text).HasNoValue, text));
    }
}
