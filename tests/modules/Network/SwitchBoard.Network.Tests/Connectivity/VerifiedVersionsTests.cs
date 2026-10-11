using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// The versions of macOS the source of this Mac's routes was verified on. The machine module has the same rule
/// with a value of its own; these hold this one to the same behaviour.
/// </summary>
public sealed class VerifiedVersionsTests
{
    private static MacOSVersion Version(string text) => MacOSVersion.Create(text).Value;

    [Theory]
    [InlineData("27.0.1", "27.0.1", "27.0.1", true)]
    [InlineData("27.0.1", "27.0.1", "27.0.0", false)]
    [InlineData("27.0.1", "27.0.1", "27.0.2", false)]
    [InlineData("27.0.1", "27.0.1", "27.0", false)]
    [InlineData("27.0.1", "27.0.1", "27.1", false)]
    [InlineData("27.0.1", "27.0.1", "28", false)]
    [InlineData("27.0.1", "27.0.1", "26.9.9", false)]
    [InlineData("27.0", "27.0", "27.0.9", true)]
    [InlineData("27.0", "27.0", "27.1", false)]
    [InlineData("27", "27", "27.9.9", true)]
    [InlineData("27", "27", "28.0", false)]
    [InlineData("26.4", "27", "26.3.9", false)]
    [InlineData("26.4", "27", "26.4", true)]
    [InlineData("26.4", "27", "27.5.1", true)]
    public void A_version_is_covered_only_inside_the_range_with_both_ends_included(string first, string last, string running, bool covered)
    {
        Assert.Equal(covered, VerifiedVersions.Of(first, last).Covers(Version(running)));
        Assert.Equal(covered, VerifiedVersions.Create(first, last).Value.Covers(Version(running)));
    }

    // SECURITY INVARIANT: a version that could not be told is never taken for one a source was verified on.
    [Fact]
    public void A_version_that_could_not_be_told_is_covered_by_no_range()
    {
        Assert.False(VerifiedVersions.Of("1", "9999").Covers(null));
    }

    [Fact]
    public void A_range_is_written_as_a_person_reads_it()
    {
        Assert.Equal("macOS 27.0.1", VerifiedVersions.Of("27.0.1", "27.0.1").ToString());
        Assert.Equal("macOS 26.4 to 27", VerifiedVersions.Of("26.4", "27").ToString());
    }

    [Theory]
    [InlineData("27.1", "27.0")]
    [InlineData("28", "27")]
    [InlineData("27.0.1", "")]
    [InlineData("", "27")]
    [InlineData("27.0.1", "latest")]
    public void What_is_no_range_is_refused_when_the_program_is_put_together(string first, string last)
    {
        Assert.Throws<ArgumentException>(() => VerifiedVersions.Of(first, last));
        Assert.True(VerifiedVersions.Create(first, last).IsFailure);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" 27")]
    [InlineData("27 ")]
    [InlineData("27.")]
    [InlineData(".27")]
    [InlineData("27..1")]
    [InlineData("27.0.1.2")]
    [InlineData("27.0.1\n")]
    [InlineData("-27")]
    [InlineData("+27")]
    [InlineData("27a")]
    [InlineData("27.0.1 (25A123)")]
    [InlineData("10000")]
    [InlineData("٢٧")]
    public void What_macos_says_of_itself_is_a_version_only_when_it_is_written_as_one(string? text)
    {
        Assert.False(MacOSVersion.TryCreate(text, out var version));
        Assert.Null(version);
        Assert.True(MacOSVersion.Create(text).IsFailure);
    }

    [Theory]
    [InlineData("27", 27, null, null)]
    [InlineData("27.0", 27, 0, null)]
    [InlineData("27.0.1", 27, 0, 1)]
    [InlineData("9999.9999.9999", 9999, 9999, 9999)]
    public void A_version_keeps_what_was_left_off_as_left_off(string text, int major, int? minor, int? patch)
    {
        var version = Version(text);

        Assert.Equal((major, minor, patch), (version.Major, version.Minor, version.Patch));
        Assert.Equal(text, version.ToString());
    }
}
