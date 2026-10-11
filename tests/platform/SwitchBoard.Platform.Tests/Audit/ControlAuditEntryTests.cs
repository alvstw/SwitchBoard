using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Audit;

public sealed class ControlAuditEntryTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);
    private static readonly Actor Operator = Actor.ForLocalOperator("operator").Value;

    private static ControlAuditEntry Record(ControlAction action, ControlOutcome outcome, string? reason, Actor? actor = null) =>
        ControlAuditEntry.Record(ControlAuditEntryId.New(Now), Now, actor ?? Operator, action, outcome, reason);

    [Fact]
    public void An_entry_captures_who_did_what_and_how_it_ended()
    {
        var tokenId = AccessTokenId.New(Now);
        var action = new ControlAction(ControlActionKind.SelectProxy, "Exit", "seattle").WithPreviousValue("tokyo");

        var entry = Record(action, ControlOutcome.Succeeded, reason: null, Actor.ForAccessToken(tokenId, "dashboard").Value);

        Assert.Equal(ActorKind.AccessToken, entry.ActorKind);
        Assert.Equal(tokenId, entry.ActorTokenId);
        Assert.Equal("dashboard", entry.ActorName);
        Assert.Equal(ControlActionKind.SelectProxy, entry.Action);
        Assert.Equal("Exit", entry.Target);
        Assert.Equal("tokyo", entry.PreviousValue);
        Assert.Equal("seattle", entry.RequestedValue);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Null(entry.Reason);
    }

    // The identity is the model's to make, from the clock it is handed, and never the store's to give: a UUID
    // of version 7, which carries that instant to the millisecond. It is the entry's own, and its key where it
    // is kept; its place in the trail is the trail's to give, and is no part of it.
    [Fact]
    public void An_identity_is_a_version_7_uuid_made_from_the_instant_it_is_handed()
    {
        var earlier = ControlAuditEntryId.New(Now);
        var later = ControlAuditEntryId.New(Now.AddMilliseconds(1));

        Assert.Equal(7, earlier.Value.Version);
        Assert.Equal(Now.ToUnixTimeMilliseconds(), Convert.ToInt64(earlier.ToString()[..12], 16));
        Assert.NotEqual(earlier, ControlAuditEntryId.New(Now));
        Assert.True(earlier.CompareTo(later) < 0);

        // The entry is recorded under the identity it is handed, and that is what its link is made over.
        var entry = ControlAuditEntry.Record(earlier, Now, Operator, new ControlAction(ControlActionKind.SelectProxy, "Exit", "seattle"), ControlOutcome.Succeeded, null);
        Assert.Equal(earlier, entry.Id);
        Assert.Equal(earlier.Value, entry.Content.Id);
    }

    [Fact]
    public void A_successful_action_carries_no_reason()
    {
        var action = new ControlAction(ControlActionKind.SelectProxy, "Exit", "seattle");

        Assert.Null(Record(action, ControlOutcome.Succeeded, "ignored").Reason);
    }

    // Recording never refuses: a trail that could reject an entry would have a gap exactly where something
    // went wrong.
    [Theory]
    [InlineData(ControlOutcome.Rejected)]
    [InlineData(ControlOutcome.Failed)]
    public void An_action_that_did_not_succeed_always_carries_a_reason(ControlOutcome outcome)
    {
        var action = new ControlAction(ControlActionKind.SelectProxy, "Exit", "seattle");

        Assert.Equal("because", Record(action, outcome, "because").Reason);
        Assert.Equal(ControlAuditEntry.UnexplainedReason, Record(action, outcome, " ").Reason);
        Assert.Equal(ControlAuditEntry.UnexplainedReason, Record(action, outcome, null).Reason);
    }

    [Fact]
    public void Caller_supplied_text_is_bounded_and_cannot_forge_lines()
    {
        var action = new ControlAction(
            ControlActionKind.SelectProxy,
            "Exit\n2026-10-10 forged entry",
            new string('x', ControlAuditConsts.MaxValueLength + 50));

        var entry = Record(action, ControlOutcome.Rejected, "bad\r\ninput" + new string('y', ControlAuditConsts.MaxReasonLength));

        Assert.DoesNotContain('\n', entry.Target);
        Assert.Equal(ControlAuditConsts.MaxValueLength, entry.RequestedValue!.Length);
        Assert.Equal(ControlAuditConsts.MaxReasonLength, entry.Reason!.Length);
        Assert.DoesNotContain(entry.Reason, char.IsControl);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("line\nbreak")]
    public void An_actor_needs_a_printable_name(string? name)
    {
        Assert.IsType<InvalidValueError>(Actor.ForLocalOperator(name).Error);
        Assert.IsType<InvalidValueError>(Actor.ForAccessToken(AccessTokenId.New(Now), name).Error);
    }
}
