using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>How one probe's answers become a signal. The clock is the test's: a moment is just a number here.</summary>
public sealed class SignalTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);

    private static TimeSpan At(double seconds) => TimeSpan.FromSeconds(seconds);

    /// <summary>Feeds answers two seconds apart, starting at the given second.</summary>
    private static Signal Heard(Signal signal, double from, params ProbeAnswer[] answers)
    {
        for (var index = 0; index < answers.Length; index++)
        {
            signal = signal.Hear(answers[index], At(from + (index * 2)), settling: false);
        }

        return signal;
    }

    private static readonly ProbeAnswer Yes = ProbeAnswer.Yes;
    private static readonly ProbeAnswer No = ProbeAnswer.No;
    private static readonly ProbeAnswer Other = ProbeAnswer.Other;

    [Fact]
    public void A_signal_that_has_heard_nothing_is_unknown()
    {
        Assert.Equal(SignalReading.Unknown, Signal.Unknown.Reading);
        Assert.Null(Signal.Unknown.HeardAt);
    }

    // Nothing decides alone: not one sample.
    [Fact]
    public void One_answer_decides_nothing()
    {
        Assert.Equal(SignalReading.Unknown, Heard(Signal.Unknown, 0, Yes).Reading);
        Assert.Equal(SignalReading.Unknown, Heard(Signal.Unknown, 0, No).Reading);
        Assert.Equal(SignalReading.Unknown, Heard(Signal.Unknown, 0, No, No).Reading);
    }

    [Fact]
    public void It_rises_after_two_successes_in_a_row()
    {
        var up = Heard(Signal.Unknown, 0, Yes, Yes);

        Assert.Equal(SignalReading.Up, up.Reading);
        Assert.Equal(At(2), up.Since);
    }

    [Fact]
    public void It_falls_after_three_failures_in_a_row_and_remembers_when_they_began()
    {
        var down = Heard(Heard(Signal.Unknown, 0, Yes, Yes), 10, No, No, No);

        Assert.Equal(SignalReading.Down, down.Reading);
        Assert.Equal(At(14), down.Since);
        Assert.Equal(At(10), down.FailingSince);
        Assert.Equal(At(14), down.FailedAt);
        Assert.True(down.IsFailing);
    }

    // "Down for ten seconds" is ten seconds of failures that were heard. It is measured from the first of them to
    // the latest, and never against the clock: time in which nothing was asked is not time it was seen to fail.
    [Fact]
    public void How_long_it_has_been_failing_is_measured_between_the_failures_it_heard()
    {
        var down = Heard(Heard(Signal.Unknown, 0, Yes, Yes), 10, No, No, No);

        Assert.Equal(TimeSpan.FromSeconds(4), down.FailingFor);
        Assert.Equal(TimeSpan.FromSeconds(4), down.Age(At(19), Interval).FailingFor);
        Assert.Equal(TimeSpan.FromSeconds(10), down.Hear(No, At(20), settling: false).FailingFor);
        Assert.Equal(TimeSpan.FromSeconds(4), down.Hear(No, At(20), settling: true).FailingFor);

        // A success ends them, and the next failure begins a new count from itself.
        var again = down.Hear(Yes, At(16), settling: false).Hear(No, At(18), settling: false);
        Assert.Equal(SignalReading.Down, again.Reading);
        Assert.Equal(TimeSpan.Zero, again.FailingFor);
        Assert.Equal(TimeSpan.FromSeconds(6), again.Hear(No, At(24), settling: false).FailingFor);
    }

    [Theory]
    [InlineData(new[] { 2, 2, 1, 1 }, SignalReading.Up)]
    [InlineData(new[] { 2, 2, 1, 1, 2 }, SignalReading.Up)]
    [InlineData(new[] { 2, 2, 1, 2, 2 }, SignalReading.Up)]
    [InlineData(new[] { 2, 2, 1, 2, 2, 1 }, SignalReading.Up)]
    [InlineData(new[] { 2, 2, 2, 1 }, SignalReading.Down)]
    [InlineData(new[] { 2, 2, 2, 1, 2 }, SignalReading.Down)]
    [InlineData(new[] { 2, 2, 2, 1, 1 }, SignalReading.Up)]
    public void A_run_that_is_broken_starts_again(int[] answers, SignalReading expected)
    {
        var signal = Heard(Heard(Signal.Unknown, 0, Yes, Yes), 10, [.. answers.Select(answer => (ProbeAnswer)answer)]);

        Assert.Equal(expected, signal.Reading);
    }

    [Fact]
    public void While_it_is_up_it_has_not_been_failing_for_any_time()
    {
        var up = Heard(Signal.Unknown, 0, Yes, Yes);
        var wavering = Heard(up, 10, No, No);

        Assert.Equal(TimeSpan.Zero, up.FailingFor);
        Assert.False(up.IsFailing);
        Assert.Equal(SignalReading.Up, wavering.Reading);
        Assert.Equal(TimeSpan.Zero, wavering.FailingFor);

        // It is still called up, and it is failing: on its way down, and proof of nothing.
        Assert.True(wavering.IsFailing);
    }

    [Fact]
    public void A_success_ends_the_failures_and_two_bring_it_back_up()
    {
        var down = Heard(Signal.Unknown, 0, No, No, No);
        var recovering = Heard(down, 10, Yes);
        var up = Heard(recovering, 12, Yes);

        Assert.Equal(SignalReading.Down, recovering.Reading);
        Assert.Null(recovering.FailingSince);
        Assert.Null(recovering.FailedAt);
        Assert.False(recovering.IsFailing);
        Assert.Equal(SignalReading.Up, up.Reading);
        Assert.Equal(At(12), up.Since);
    }

    // After a wake, a change of network, or a fresh engine, the first failures mean nothing: Wi-Fi has to
    // associate and the exits have to shake hands again.
    [Fact]
    public void While_settling_a_failure_is_not_counted_and_a_success_is()
    {
        var up = Heard(Signal.Unknown, 0, Yes, Yes);
        var settled = up
            .Hear(No, At(10), settling: true)
            .Hear(No, At(12), settling: true)
            .Hear(No, At(14), settling: true)
            .Hear(No, At(16), settling: true);

        Assert.Equal(
            (up.Reading, up.Since, up.HeardAt, up.FailingSince, up.IsFailing),
            (settled.Reading, settled.Since, settled.HeardAt, settled.FailingSince, settled.IsFailing));

        var afterwards = Heard(settled, 18, No, No);
        Assert.Equal(SignalReading.Up, afterwards.Reading);
        Assert.Equal(At(18), afterwards.FailingSince);

        Assert.Equal(SignalReading.Up, Signal.Unknown.Hear(Yes, At(0), settling: true).Hear(Yes, At(2), settling: true).Reading);
    }

    // Up means two good answers with nothing but good answers between them. A failure that is not counted
    // towards falling still stands between the two.
    [Fact]
    public void While_settling_a_failure_between_two_successes_still_keeps_them_apart()
    {
        var signal = Signal.Unknown
            .Hear(Yes, At(0), settling: true)
            .Hear(No, At(2), settling: true)
            .Hear(Yes, At(4), settling: true);

        Assert.Equal(SignalReading.Unknown, signal.Reading);
        Assert.False(signal.IsFailing);
        Assert.Equal(SignalReading.Up, signal.Hear(Yes, At(6), settling: false).Reading);
    }

    // After a wake, a change of network, or an engine that came back, what was heard before says nothing about now.
    [Fact]
    public void A_signal_that_forgets_starts_from_nothing_whatever_it_was()
    {
        var up = Heard(Signal.Unknown, 0, Yes, Yes);
        var down = Heard(Signal.Unknown, 0, No, No, No, No, No, No);

        foreach (var forgotten in new[] { up.Forget(At(50)), down.Forget(At(50)), Heard(up, 10, No).Forget(At(50)) })
        {
            Assert.Equal(SignalReading.Unknown, forgotten.Reading);
            Assert.Equal(At(50), forgotten.Since);
            Assert.Null(forgotten.HeardAt);
            Assert.False(forgotten.IsFailing);
            Assert.Equal(TimeSpan.Zero, forgotten.FailingFor);
            Assert.Equal(SignalReading.Unknown, Heard(forgotten, 52, Yes).Reading);
            Assert.Equal(SignalReading.Unknown, Heard(forgotten, 52, No, No).Reading);
        }

        Assert.Same(Signal.NotAsked, Signal.NotAsked.Forget(At(50)));
        Assert.Same(Signal.Unknown, Signal.Unknown.Forget(At(50)));
    }

    [Fact]
    public void An_answer_older_than_three_intervals_is_no_answer()
    {
        var up = Heard(Signal.Unknown, 0, Yes, Yes);

        Assert.Equal(SignalReading.Up, up.Age(At(8), Interval).Reading);

        var stale = up.Age(At(8.1), Interval);
        Assert.Equal(SignalReading.Unknown, stale.Reading);
        Assert.Equal(At(8.1), stale.Since);
        Assert.Null(stale.HeardAt);

        // And it starts from nothing: one success is not enough again.
        Assert.Equal(SignalReading.Unknown, Heard(stale, 10, Yes).Reading);
    }

    // Unknown never counts as down: a monitor that stopped hearing must not look like a network that stopped working.
    [Fact]
    public void A_signal_that_was_down_and_has_grown_old_is_unknown_and_not_down()
    {
        var down = Heard(Signal.Unknown, 0, No, No, No);
        var stale = down.Age(At(60), Interval);

        Assert.Equal(SignalReading.Unknown, stale.Reading);
        Assert.Equal(TimeSpan.Zero, stale.FailingFor);
        Assert.False(stale.IsFailing);
    }

    [Fact]
    public void Ageing_changes_nothing_about_a_signal_that_is_fresh_unknown_or_not_asked()
    {
        var fresh = Heard(Signal.Unknown, 0, No);

        Assert.Same(fresh, fresh.Age(At(4), Interval));
        Assert.Same(Signal.Unknown, Signal.Unknown.Age(At(1000), Interval));
        Assert.Same(Signal.NotAsked, Signal.NotAsked.Age(At(1000), Interval));
    }

    [Fact]
    public void A_probe_that_is_not_asked_says_nothing_and_starts_from_nothing_when_it_is_asked_again()
    {
        var withdrawn = Heard(Signal.Unknown, 0, No, No, No).Withdraw(At(10));

        Assert.Equal(SignalReading.NotAsked, withdrawn.Reading);
        Assert.Equal(At(10), withdrawn.Since);
        Assert.Equal(TimeSpan.Zero, withdrawn.FailingFor);
        Assert.Same(withdrawn, withdrawn.Withdraw(At(30)));

        var asked = Heard(withdrawn, 40, No);
        Assert.Equal(SignalReading.Unknown, asked.Reading);
        Assert.Equal(At(40), asked.Since);
        Assert.Equal(SignalReading.Unknown, Heard(asked, 42, No).Reading);
        Assert.Equal(SignalReading.Down, Heard(asked, 42, No, No).Reading);
    }

    // Only the daemon's own check of the direct path can find something else answering. It is a sign-in page
    // only when every one of the failures that brought the signal down was that.
    [Theory]
    [InlineData(new[] { 3, 3, 3 }, SignalReading.Intercepted)]
    [InlineData(new[] { 2, 3, 3 }, SignalReading.Down)]
    [InlineData(new[] { 3, 3, 2 }, SignalReading.Down)]
    [InlineData(new[] { 2, 3, 3, 3 }, SignalReading.Intercepted)]
    [InlineData(new[] { 3, 3, 3, 2 }, SignalReading.Down)]
    [InlineData(new[] { 3, 3, 3, 2, 3, 3 }, SignalReading.Down)]
    [InlineData(new[] { 3, 3, 3, 2, 3, 3, 3 }, SignalReading.Intercepted)]
    public void Something_else_answering_is_intercepted_only_when_it_is_all_that_answered(int[] answers, SignalReading expected)
    {
        var signal = Heard(Signal.Unknown, 0, [.. answers.Select(answer => (ProbeAnswer)answer)]);

        Assert.Equal(expected, signal.Reading);
        Assert.Equal(At(0), signal.FailingSince);
    }

    [Fact]
    public void Its_thresholds_are_the_designs()
    {
        Assert.Equal((3, 2, 3), (Signal.FailuresToFall, Signal.SuccessesToRise, Signal.IntervalsUntilStale));
        Assert.Equal((1, 2, 3), ((int)Yes, (int)No, (int)Other));
    }
}
