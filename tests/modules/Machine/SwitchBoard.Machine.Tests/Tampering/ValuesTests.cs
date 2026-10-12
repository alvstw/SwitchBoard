using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>The values a watched set is made of: a member's identity, its fingerprint, and who approved it.</summary>
public sealed class ValuesTests
{
    [Theory]
    [InlineData("com.example.agent")]
    [InlineData("com.example.agent /Library/Application Support/Example/agent (Example Developer, ABCDE12345)")]
    [InlineData("/etc/pam.d/sudo")]
    [InlineData("Ünïcödé /Library/Exämple/日本語 𝄞")]
    public void An_identity_that_can_be_shown_as_it_is_is_taken_as_it_is(string identity) =>
        Assert.Equal(identity, MemberIdentity.Create(identity).Value.Value);

    // SECURITY INVARIANT: an identity is text this Mac gave, and it ends up on a terminal and on a page. Nothing
    // that moves a cursor, hides text, or turns it round is taken, and neither is half a character.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" leading")]
    [InlineData("trailing ")]
    [InlineData("a\nb")]
    [InlineData("a\u001b[2Jb")]
    [InlineData("a\u202eb")]
    [InlineData("a\u200bb")]
    [InlineData("a\u2028b")]
    [InlineData("a\ue000b")]
    public void An_identity_that_cannot_be_shown_as_it_is_is_refused(string? identity) =>
        Assert.IsType<InvalidValueError>(MemberIdentity.Create(identity).Error);

    // Made when the test runs: an attribute's text is written as UTF-8, and half a character does not survive it.
    [Theory]
    [InlineData(0xd800, "b")]
    [InlineData(0xdbff, "")]
    [InlineData(0xdc00, "b")]
    [InlineData(0xdfff, "")]
    public void An_identity_that_holds_half_a_character_is_refused(int half, string after) =>
        Assert.IsType<InvalidValueError>(MemberIdentity.Create($"a{(char)half}{after}").Error);

    [Fact]
    public void An_identity_has_a_limit_on_its_length()
    {
        Assert.True(MemberIdentity.Create(new string('a', TamperingConsts.MaxIdentityLength)).IsSuccess);
        Assert.True(MemberIdentity.Create(new string('a', TamperingConsts.MaxIdentityLength + 1)).IsFailure);
    }

    // Two members are one only when their identities are the same, character for character: no culture decides it.
    [Fact]
    public void Identities_are_ordered_and_compared_by_their_characters_alone()
    {
        var upper = MemberIdentity.Create("B").Value;
        var lower = MemberIdentity.Create("a").Value;
        var composed = MemberIdentity.Create("é").Value;
        var decomposed = MemberIdentity.Create("é").Value;

        Assert.True(upper.CompareTo(lower) < 0);
        Assert.NotEqual(composed, decomposed);
        Assert.NotEqual(0, composed.CompareTo(decomposed));
    }

    // SECURITY INVARIANT: the inventory is a map of this Mac's weak places. A member that ends up in a log line or
    // an exception says what it is, and never which.
    [Fact]
    public void A_member_and_its_identity_never_print_what_the_member_is()
    {
        var member = MadeUp.LaunchItem("com.example.agent");

        Assert.DoesNotContain("example", member.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("example", member.Identity.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("example", $"{member}", StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_fingerprint_is_a_sha_256_in_lowercase_hexadecimal()
    {
        var fingerprint = Fingerprint.Of("made-up"u8);

        Assert.Equal(TamperingConsts.DigestLength, fingerprint.Value.Length);
        Assert.Equal(fingerprint, Fingerprint.Create(fingerprint.Value).Value);
        Assert.Matches("^[0-9a-f]{64}$", fingerprint.Value);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg")]
    [InlineData(" 123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public void What_is_not_a_sha_256_in_lowercase_hexadecimal_is_no_fingerprint(string? value)
    {
        Assert.True(Fingerprint.Create(value).IsFailure);
        Assert.False(Fingerprint.IsDigest(value));
    }

    [Fact]
    public void Whoever_approves_is_named_as_the_audit_trail_names_them_cleaned_and_bounded()
    {
        Assert.Equal("dashboard", Approver.Create("  dashboard ").Value.Value);
        Assert.Equal("a b", Approver.Create("a\u001bb").Value.Value);
        Assert.Equal(TamperingConsts.MaxApproverLength, Approver.Create(new string('a', 500)).Value.Value.Length);
        Assert.IsType<InvalidValueError>(Approver.Create(null).Error);
        Assert.IsType<InvalidValueError>(Approver.Create(" \n ").Error);
    }

    // Whatever name an approval writes is read back as the name it wrote, so that no approval is lost to its own
    // name; and what is stored is taken only as an approval wrote it.
    [Theory]
    [InlineData("dashboard")]
    [InlineData("  dashboard ")]
    [InlineData("a\u001bb")]
    [InlineData("a\ud83d\ude00b")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa b")]
    public void A_name_an_approval_writes_is_read_back_as_it_was_written(string name)
    {
        var written = Approver.Create(name).Value;

        Assert.Equal(written, Approver.Stored(written.Value).Value);
        Assert.Equal(written.Value == name, Approver.Stored(name).HasValue);
    }
}
