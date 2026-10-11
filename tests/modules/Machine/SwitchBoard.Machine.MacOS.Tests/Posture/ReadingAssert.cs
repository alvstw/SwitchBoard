using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

internal static class ReadingAssert
{
    public static readonly DateTimeOffset At = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    public static Reading Of(this IReadOnlyList<Reading> readings, Protection protection) => Assert.Single(readings, reading => reading.Protection == protection);

    /// <summary>
    /// How a reading stands once it is taken on a version of macOS its source was verified on. A source cannot
    /// know which macOS it is read on, so what it answers is unverified, and stands so, until whoever asked it
    /// takes the reading with the version that is running.
    /// </summary>
    public static ReadingStanding StandsWhenVerified(Reading reading) =>
        reading.TakenOn(MacOSVersion.Create("27.0.1").Value, VerifiedVersions.Of("27.0.1", "27.0.1")).Standing;

    public static void IsOn(Reading reading, string detail)
    {
        Assert.Equal(ReadingState.On, reading.State);
        Assert.Equal(detail, reading.Detail);
        Assert.Equal(At, reading.At);
    }

    public static void IsOff(Reading reading, string detail)
    {
        Assert.Equal(ReadingState.Off, reading.State);
        Assert.Equal(detail, reading.Detail);
        Assert.Equal(At, reading.At);
    }

    public static void IsNotRead(Reading reading, NotReadReason why, string? detail = null)
    {
        Assert.Equal(ReadingState.NotRead, reading.State);
        Assert.Equal(ReadingStanding.NotRead, reading.Standing);
        Assert.Equal(why, reading.NotReadBecause);
        Assert.Equal(At, reading.At);
        Assert.NotEmpty(reading.Detail);
        if (detail is not null)
        {
            Assert.Equal(detail, reading.Detail);
        }
    }
}
