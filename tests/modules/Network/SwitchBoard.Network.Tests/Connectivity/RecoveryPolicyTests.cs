using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

public sealed class RecoveryPolicyTests
{
    private static readonly DateTimeOffset Earlier = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset Now = Earlier.AddHours(1);

    // SECURITY INVARIANT: nothing is asked by being installed. Where nobody has set the mode, it is off.
    [Fact]
    public void Where_nobody_has_set_it_the_mode_is_off_and_was_never_changed()
    {
        var policy = RecoveryPolicy.NeverSet();

        Assert.Equal(RecoveryMode.Off, policy.Mode);
        Assert.Equal(RecoveryMode.Off, policy.Effective);
        Assert.Null(policy.ChangedAt);
        Assert.Equal(RecoveryPolicyId.TheOnly, policy.Id);
    }

    [Fact]
    public void There_is_one_policy_and_so_one_identity()
    {
        Assert.Equal(RecoveryPolicy.NeverSet().Id, RecoveryPolicy.NeverSet().Id);
        Assert.Equal(1, RecoveryPolicyId.TheOnly.Value);
        Assert.Equal("1", RecoveryPolicyId.TheOnly.ToString());
    }

    [Fact]
    public void Setting_another_mode_changes_it_and_says_from_what_to_what()
    {
        var policy = RecoveryPolicy.NeverSet();

        var change = policy.Set(RecoveryMode.Watch, Now).Value;

        Assert.Equal(new RecoveryModeChange(RecoveryMode.Off, RecoveryMode.Watch), change);
        Assert.False(change.IsNoOp);
        Assert.Equal(new RecoveryModeChanged(RecoveryMode.Off, RecoveryMode.Watch, Now), change.ToEvent(Now));
        Assert.Equal(RecoveryMode.Watch, policy.Mode);
        Assert.Equal(RecoveryMode.Watch, policy.Effective);
        Assert.Equal(Now, policy.ChangedAt);
    }

    [Fact]
    public void Setting_the_mode_it_has_changes_nothing_and_is_not_a_failure()
    {
        var policy = RecoveryPolicy.Stored((int)RecoveryMode.Watch, Earlier);

        var change = policy.Set(RecoveryMode.Watch, Now);

        Assert.True(change.IsSuccess);
        Assert.True(change.Value.IsNoOp);
        Assert.Equal(RecoveryMode.Watch, policy.Mode);
        Assert.Equal(Earlier, policy.ChangedAt);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(-1)]
    public void A_mode_that_does_not_exist_is_refused_with_the_ones_that_do(int asked)
    {
        var policy = RecoveryPolicy.Stored((int)RecoveryMode.Watch, Earlier);

        var refused = policy.Set((RecoveryMode)asked, Now);

        var error = Assert.IsType<InvalidValueError>(refused.Error);
        Assert.Contains("Off, Watch", error.Message, StringComparison.Ordinal);
        Assert.Equal(RecoveryMode.Watch, policy.Mode);
        Assert.Equal(Earlier, policy.ChangedAt);
    }

    // SECURITY INVARIANT: what is stored is input, not truth. Whoever can write the file can put any number
    // where the mode is, and a number that is no mode is leave to do nothing.
    [Theory]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    public void A_stored_number_that_is_no_mode_is_acted_on_as_off(int stored)
    {
        Assert.False(Enum.IsDefined((RecoveryMode)stored), "This number has become a mode; the test needs another.");

        var policy = RecoveryPolicy.Stored(stored, Earlier);

        Assert.Equal(RecoveryMode.Off, policy.Effective);
        Assert.Equal(stored, (int)policy.Mode);
    }

    // A number that is no mode today could be one in a later version. Once someone has set a mode, the store
    // must say that mode, and not go on holding the number.
    [Fact]
    public void Setting_the_mode_that_is_acted_on_still_replaces_a_stored_number_that_is_no_mode()
    {
        var policy = RecoveryPolicy.Stored(2, Earlier);

        var change = policy.Set(RecoveryMode.Off, Now).Value;

        Assert.True(change.IsNoOp);
        Assert.Equal(RecoveryMode.Off, policy.Mode);
        Assert.Equal(Now, policy.ChangedAt);
    }

    // What the store held was not a number at all: text, bytes, a fraction, a number too large. It is no mode
    // either, and whatever is kept for it must never become one.
    [Fact]
    public void What_was_stored_and_is_not_a_number_is_acted_on_as_off_and_is_replaced_when_a_mode_is_set()
    {
        var policy = RecoveryPolicy.Stored(mode: null, Earlier);

        Assert.Equal(RecoveryMode.Off, policy.Effective);
        Assert.False(Enum.IsDefined(policy.Mode));
        Assert.True((int)policy.Mode < 0);

        var change = policy.Set(RecoveryMode.Off, Now).Value;

        Assert.True(change.IsNoOp);
        Assert.Equal(RecoveryMode.Off, policy.Mode);
        Assert.Equal(Now, policy.ChangedAt);
    }

    // What stands for "not a number" is a negative number, so no mode may ever be one.
    [Fact]
    public void No_mode_is_a_negative_number()
    {
        Assert.All(Enum.GetValues<RecoveryMode>(), mode => Assert.True((int)mode >= 0, $"{mode} is {(int)mode}."));
    }

    [Fact]
    public void A_policy_read_from_the_store_is_as_it_was_stored_and_is_the_one_policy()
    {
        var policy = RecoveryPolicy.Stored((int)RecoveryMode.Watch, Earlier);

        Assert.Equal(RecoveryMode.Watch, policy.Mode);
        Assert.Equal(RecoveryMode.Watch, policy.Effective);
        Assert.Equal(Earlier, policy.ChangedAt);
        Assert.Equal(RecoveryPolicyId.TheOnly, policy.Id);
        Assert.Null(RecoveryPolicy.Stored((int)RecoveryMode.Off, changedAt: null).ChangedAt);
    }

    // Whoever set the mode is answered with what the next reading says, and a store keeps an instant to the
    // millisecond. So does the policy, in UTC.
    [Fact]
    public void When_it_was_changed_is_kept_to_the_millisecond_in_utc()
    {
        var policy = RecoveryPolicy.NeverSet();
        var at = new DateTimeOffset(2026, 10, 11, 17, 30, 15, 123, TimeSpan.FromHours(8)).AddTicks(4567);

        policy.Set(RecoveryMode.Watch, at);

        Assert.Equal(new DateTimeOffset(2026, 10, 11, 9, 30, 15, 123, TimeSpan.Zero), policy.ChangedAt);
        Assert.Equal(TimeSpan.Zero, policy.ChangedAt!.Value.Offset);
        Assert.Equal(policy.ChangedAt, DateTimeOffset.FromUnixTimeMilliseconds(policy.ChangedAt.Value.ToUnixTimeMilliseconds()));
    }

    [Fact]
    public void From_a_stored_number_that_is_no_mode_a_change_is_a_change_from_off()
    {
        var policy = RecoveryPolicy.Stored(7, Earlier);

        var change = policy.Set(RecoveryMode.Watch, Now).Value;

        Assert.Equal(new RecoveryModeChange(RecoveryMode.Off, RecoveryMode.Watch), change);
        Assert.Equal(RecoveryMode.Watch, policy.Mode);
    }
}
