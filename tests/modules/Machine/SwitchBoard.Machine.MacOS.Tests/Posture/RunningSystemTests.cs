using System.Text;
using SwitchBoard.Machine.MacOS.Posture;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

public sealed class RunningSystemTests
{
    private static RunningSystem Answering(byte[] bytes, int error = 0) => new((_, _) => new SystemAnswer<byte[]>(bytes, error));

    [Theory]
    [InlineData("27.0.1\0", "27.0.1")]
    [InlineData("27.0\0", "27.0")]
    [InlineData("26.6.2", "26.6.2")]
    [InlineData("27.0.1\0left over", "27.0.1")]
    public void The_version_is_what_the_kernel_says_up_to_its_end(string said, string version)
    {
        Assert.Equal(version, Answering(Encoding.ASCII.GetBytes(said)).Version().Value.ToString());
    }

    // What the kernel says of itself is input all the same. What is not written as a version is no version, and
    // no version means no source is asked.
    [Theory]
    [InlineData("")]
    [InlineData("\0")]
    [InlineData("27.0.1 (a)")]
    [InlineData("macOS 27")]
    [InlineData("27.0.1\n")]
    public void What_is_not_written_as_a_version_is_no_version(string said)
    {
        Assert.True(Answering(Encoding.ASCII.GetBytes(said)).Version().HasNoValue);
    }

    [Fact]
    public void A_call_that_fails_gives_no_version()
    {
        Assert.True(Answering(Encoding.ASCII.GetBytes("27.0.1\0"), error: 2).Version().HasNoValue);
    }

    // A macOS that does not have the call has told no version. What is then read is unverified, and nothing
    // that asks which macOS this is has an exception to deal with.
    [Fact]
    public void A_macOS_that_does_not_have_the_call_or_its_library_gives_no_version()
    {
        Assert.True(new RunningSystem((_, _) => throw new EntryPointNotFoundException("sysctlbyname")).Version().HasNoValue);
        Assert.True(new RunningSystem((_, _) => throw new DllNotFoundException("/usr/lib/libSystem.B.dylib")).Version().HasNoValue);
    }

    [Fact]
    public void It_asks_the_kernel_by_name_for_a_bounded_answer_and_only_once()
    {
        var asked = new List<(string Name, int Most)>();
        var system = new RunningSystem((name, most) =>
        {
            asked.Add((name, most));
            return new SystemAnswer<byte[]>(Encoding.ASCII.GetBytes("27.0.1\0"), 0);
        });

        Assert.Equal("27.0.1", system.Version().Value.ToString());
        Assert.Equal("27.0.1", system.Version().Value.ToString());
        Assert.Equal(("kern.osproductversion", 32), Assert.Single(asked));
    }

    // ---- the real calls -----------------------------------------------------------------------------------------

    // Every real call a test makes is given up at the deadline the module gives a source, so that one that
    // hangs fails its test and does not hang the run.
    [Fact]
    public void The_real_call_says_which_macOS_this_Mac_runs()
    {
        var version = RealSources.WithinTheDeadline(() => new RunningSystem(MacSystem.KernelValue).Version());

        Assert.True(version.HasValue);
        Assert.True(version.Value.Major >= 11);
        Assert.Equal(Environment.OSVersion.Version.Major, version.Value.Major);
        Assert.Equal(version, RealSources.ThisMac.Version());
    }

    [Fact]
    public void The_real_call_fails_for_a_name_the_kernel_does_not_have_and_for_an_answer_longer_than_was_asked_for()
    {
        var unknown = RealSources.WithinTheDeadline(() => MacSystem.KernelValue("switchboard.no.such.value", 16));
        var cut = RealSources.WithinTheDeadline(() => MacSystem.KernelValue(RunningSystem.ValueName, 2));

        Assert.Equal(MacSystem.NoSuchEntry, unknown.Error);
        Assert.Empty(unknown.Value);
        Assert.True(cut.Failed);
        Assert.Empty(cut.Value);
    }
}
