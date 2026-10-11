using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Tests.Posture;

public sealed class VerifiedVersionsTests
{
    private static Maybe<MacOSVersion> Running(string version) => MacOSVersion.Create(version).Value;

    [Theory]
    [InlineData("27", 27, null, null)]
    [InlineData("27.0", 27, 0, null)]
    [InlineData("27.0.1", 27, 0, 1)]
    [InlineData("10.15.7", 10, 15, 7)]
    [InlineData("9999.9999.9999", 9999, 9999, 9999)]
    public void A_version_of_macOS_is_one_to_three_numbers_and_keeps_what_was_left_off(string written, int major, int? minor, int? patch)
    {
        var version = MacOSVersion.Create(written).Value;

        Assert.Equal((major, minor, patch), (version.Major, version.Minor, version.Patch));
        Assert.Equal(written, version.ToString());
    }

    // What macOS says of itself is input. Anything that is not exactly a version is no version.
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("27.")]
    [InlineData(".27")]
    [InlineData("27..1")]
    [InlineData("27.0.1.2")]
    [InlineData("27.0.1 ")]
    [InlineData(" 27.0.1")]
    [InlineData("27.0.1\n")]
    [InlineData("-27")]
    [InlineData("+27")]
    [InlineData("27.0a")]
    [InlineData("27,0")]
    [InlineData("0x1B")]
    [InlineData("10000")]
    [InlineData("27.0.１")]
    [InlineData("macOS 27")]
    [InlineData("27A123")]
    [InlineData("27.0.1 (a)")]
    public void What_is_not_written_as_a_version_is_refused(string? written)
    {
        Assert.IsType<InvalidValueError>(MacOSVersion.Create(written).Error);
    }

    [Fact]
    public void One_version_is_a_range_that_covers_that_version_and_no_other()
    {
        var versions = VerifiedVersions.Create("27.0.1", "27.0.1").Value;

        Assert.True(versions.Covers(Running("27.0.1")));
        Assert.False(versions.Covers(Running("27.0")));
        Assert.False(versions.Covers(Running("27.0.0")));
        Assert.False(versions.Covers(Running("27.0.2")));
        Assert.False(versions.Covers(Running("27.1")));
        Assert.False(versions.Covers(Running("26.6.2")));
        Assert.False(versions.Covers(Running("28")));
        Assert.Equal("macOS 27.0.1", versions.ToString());
    }

    // The last end covers what it leaves off, so that whoever has looked at later versions can say how far:
    // 27.0 is every 27.0.x and 27 is every 27.x. The first end is exact.
    [Theory]
    [InlineData("27.0.1", "27.0", "27.0.1", true)]
    [InlineData("27.0.1", "27.0", "27.0.9", true)]
    [InlineData("27.0.1", "27.0", "27.0", false)]
    [InlineData("27.0.1", "27.0", "27.1", false)]
    [InlineData("27.0.1", "27", "27.4.2", true)]
    [InlineData("27.0.1", "27", "28.0", false)]
    [InlineData("26.4", "27.0.1", "26.3.9", false)]
    [InlineData("26.4", "27.0.1", "26.4", true)]
    [InlineData("26.4", "27.0.1", "26.9.9", true)]
    [InlineData("26.4", "27.0.1", "27", true)]
    [InlineData("26.4", "27.0.1", "27.0.1", true)]
    [InlineData("26.4", "27.0.1", "27.0.2", false)]
    [InlineData("26", "26", "26.0", true)]
    [InlineData("26", "26", "25.9.9", false)]
    public void A_range_covers_from_its_first_version_to_its_last_and_no_further(string first, string last, string running, bool covered)
    {
        Assert.Equal(covered, VerifiedVersions.Create(first, last).Value.Covers(Running(running)));
    }

    // What is compared is the version and nothing finer. Whatever macOS gives one version to is covered alike,
    // whichever build of it runs: a range has no way to name a build, and nothing here says it does.
    [Fact]
    public void A_range_is_of_versions_and_has_nothing_finer_to_go_by()
    {
        var versions = VerifiedVersions.Of("27.0.1", "27.0.1");

        Assert.Equal((27, 0, 1), (versions.First.Major, versions.First.Minor, versions.First.Patch));
        Assert.Equal(versions.First, versions.Last);
        Assert.Equal(["First", "Last"], typeof(VerifiedVersions).GetProperties().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["Major", "Minor", "Patch"], typeof(MacOSVersion).GetProperties().Select(property => property.Name).Order(StringComparer.Ordinal));
    }

    // SECURITY INVARIANT: a version that could not be told is covered by no range. Unknown is never inside.
    [Fact]
    public void A_version_that_could_not_be_told_is_covered_by_nothing()
    {
        Assert.False(VerifiedVersions.Create("1", "9999").Value.Covers(Maybe<MacOSVersion>.None));
    }

    [Theory]
    [InlineData("27.0.2", "27.0.1")]
    [InlineData("28", "27")]
    [InlineData("27.1", "27.0")]
    [InlineData("27.0.1", "")]
    [InlineData("", "27.0.1")]
    [InlineData("27.0.1", "twenty-seven")]
    public void A_range_that_ends_before_it_begins_or_is_not_written_as_versions_is_refused(string first, string last)
    {
        Assert.IsType<InvalidValueError>(VerifiedVersions.Create(first, last).Error);
        Assert.Throws<ArgumentException>(() => VerifiedVersions.Of(first, last));
    }

    [Fact]
    public void A_range_says_both_ends_when_they_differ()
    {
        Assert.Equal("macOS 26.4 to 27.0", VerifiedVersions.Of("26.4", "27.0").ToString());
    }
}
