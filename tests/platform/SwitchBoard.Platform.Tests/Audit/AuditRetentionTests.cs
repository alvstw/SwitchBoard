using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Audit;

public sealed class AuditRetentionTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);

    /// <summary>The smallest cap there is, so that a trail beyond it stays small enough to read in a test.</summary>
    private const int Cap = ControlAuditConsts.LowestCap;

    private static readonly AuditRetention Retention = AuditRetention.Create(ControlAuditConsts.LowestRetentionDays, Cap).Value;

    // The values the owner agreed to, and the ranges a setting may choose from. A change to one is a decision.
    [Fact]
    public void Unless_a_setting_says_otherwise_the_trail_keeps_a_year_and_a_hundred_thousand_entries()
    {
        Assert.Equal((365, 100_000), (ControlAuditConsts.DefaultRetentionDays, ControlAuditConsts.DefaultCap));
        Assert.Equal((30, 3650), (ControlAuditConsts.LowestRetentionDays, ControlAuditConsts.HighestRetentionDays));
        Assert.Equal((1_000, 1_000_000), (ControlAuditConsts.LowestCap, ControlAuditConsts.HighestCap));

        Assert.Equal(TimeSpan.FromDays(365), AuditRetention.Default.Period);
        Assert.Equal(100_000, AuditRetention.Default.Cap);
        Assert.Equal(AuditRetention.Default, AuditRetention.Create(ControlAuditConsts.DefaultRetentionDays, ControlAuditConsts.DefaultCap).Value);
    }

    // SECURITY INVARIANT: the audit trail cannot be made to forget by a setting. Below the floor of either
    // limit there is no retention to be had, so there is nothing a program could be started with.
    [Theory]
    [InlineData(30, 1_000, true)]
    [InlineData(3650, 1_000_000, true)]
    [InlineData(365, 100_000, true)]
    [InlineData(29, 1_000, false)]
    [InlineData(3651, 1_000, false)]
    [InlineData(0, 100_000, false)]
    [InlineData(-365, 100_000, false)]
    [InlineData(30, 999, false)]
    [InlineData(30, 1_000_001, false)]
    [InlineData(365, 0, false)]
    [InlineData(365, -1, false)]
    [InlineData(int.MaxValue, int.MaxValue, false)]
    public void Each_limit_has_a_floor_and_a_ceiling(int days, int cap, bool valid)
    {
        var created = AuditRetention.Create(days, cap);

        Assert.Equal(valid, created.IsSuccess);
        if (valid)
        {
            Assert.Equal((TimeSpan.FromDays(days), cap), (created.Value.Period, created.Value.Cap));
        }
        else
        {
            Assert.IsType<InvalidValueError>(created.Error);
        }
    }

    [Fact]
    public void A_refusal_says_every_limit_that_was_out_of_range_and_what_was_given()
    {
        var both = AuditRetention.Create(7, 10).Error.Message;
        var one = AuditRetention.Create(365, 10).Error.Message;

        Assert.Contains("between 30 and 3650 days; 7 was given", both, StringComparison.Ordinal);
        Assert.Contains("between 1000 and 1000000 entries at most; 10 was given", both, StringComparison.Ordinal);
        Assert.DoesNotContain("days", one, StringComparison.Ordinal);
    }

    // Exactly at the limit: an entry that occurred a whole period ago, to the instant, is where the window
    // begins, and the window begins with it inside.
    [Fact]
    public void The_window_begins_a_period_before_now()
    {
        Assert.Equal(Now.AddDays(-30), Retention.WindowStartsAt(Now));
        Assert.Equal(Now.AddDays(-365), AuditRetention.Default.WindowStartsAt(Now));
    }

    public static TheoryData<string, long, long, long, long> Decisions => new()
    {
        // what it shows, recorded, dropped so far, outside the window, how many go
        { "A trail that was never written to", 0, 0, 0, 0 },
        { "A trail that has dropped everything it ever held", 500, 500, 0, 0 },
        { "Nothing to drop", 10, 0, 0, 0 },
        { "Exactly at the cap", Cap, 0, 0, 0 },
        { "One beyond the cap", Cap + 1, 0, 0, 1 },
        { "Exactly at the cap after earlier trims", Cap + 700, 700, 0, 0 },
        { "Beyond the cap after earlier trims", Cap + 700, 200, 0, 500 },
        { "Some outside the window", 10, 0, 3, 3 },
        { "All outside the window", 10, 0, 10, 10 },
        { "All outside the window after earlier trims", 60, 50, 10, 10 },
        { "Both limits, and the cap takes more", Cap + 5, 0, 3, 5 },
        { "Both limits, and the window takes more", Cap + 5, 0, 9, 9 },
        { "Both limits, and they take the same", Cap + 5, 0, 5, 5 },
        { "Far beyond the cap and all outside the window", 3 * Cap, 0, 3 * Cap, 3 * Cap },
    };

    [Theory]
    [MemberData(nameof(Decisions))]
    public void The_oldest_go_as_many_as_the_limit_that_is_reached_first_takes(string shows, long recorded, long dropped, long outsideWindow, long go)
    {
        var extent = new AuditTrailExtent(recorded, dropped, recorded > dropped ? Now.AddDays(-1) : null);

        var trim = Retention.Decide(extent, outsideWindow);

        Assert.True(go == trim.Count, $"{shows}: {trim.Count} would go, not {go}.");
        Assert.Equal(dropped, trim.DroppedBefore);
        Assert.Equal(dropped + go, trim.DroppedAfter);

        // What is left is within both limits, and nothing more went than had to.
        Assert.True(extent.Held - trim.Count <= Cap);
        Assert.True(trim.Count == 0 || trim.Count == Math.Max(extent.Held - Cap, outsideWindow));
    }

    // A trim says where the trail is to begin, not how many to take from it. Decided again from where the first
    // left the trail, it takes nothing more.
    [Fact]
    public void A_trim_that_was_carried_out_decides_nothing_more_the_second_time()
    {
        var first = Retention.Decide(new AuditTrailExtent(Cap + 40, 10, Now), outsideWindow: 12);
        var second = Retention.Decide(new AuditTrailExtent(Cap + 40, first.DroppedAfter, Now), outsideWindow: 0);

        Assert.Equal(30, first.Count);
        Assert.Equal(0, second.Count);
        Assert.Equal(first.DroppedAfter, second.DroppedAfter);
    }

    // What the store reports is input. A count that cannot be is not followed into dropping more than is held,
    // or into counting backwards.
    [Theory]
    [InlineData(10, 0, 25, 10)]
    [InlineData(10, 0, -4, 0)]
    [InlineData(10, 30, 5, 0)]
    public void A_count_that_cannot_be_drops_no_more_than_the_trail_holds(long recorded, long dropped, long outsideWindow, long go)
    {
        var trim = Retention.Decide(new AuditTrailExtent(recorded, dropped, Now), outsideWindow);

        Assert.Equal(go, trim.Count);
        Assert.True(trim.DroppedAfter >= trim.DroppedBefore);
    }

    [Fact]
    public void An_extent_says_how_many_entries_are_held()
    {
        Assert.Equal(7, new AuditTrailExtent(Recorded: 10, Dropped: 3, Now).Held);
        Assert.Equal(0, default(AuditTrailExtent).Held);
        Assert.Null(default(AuditTrailExtent).OldestKeptAt);
    }
}
