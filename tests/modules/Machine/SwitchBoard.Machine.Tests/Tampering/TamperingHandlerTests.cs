using CSharpFunctionalExtensions;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Tests.Fakes;
using SwitchBoard.Platform.Abstractions.Audit;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>The two use cases of the watch for tampering, as functions, with sources and a store a test writes.</summary>
public sealed class TamperingHandlerTests
{
    private static readonly ActorDto Dashboard = new(ActorKind.AccessToken, Guid.CreateVersion7(), "dashboard");
    private static readonly DateTimeOffset Start = new(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);

    // How long a test waits for what it is testing before it fails. Only a test that would never end waits so long.
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    private readonly FakeTimeProvider _time = new(Start);
    private readonly FakeBaselineRepository _store = new();
    private readonly FakeSetSource _launchItems = new(WatchedSet.LaunchItems, MadeUp.LaunchItem("com.example.agent"), MadeUp.LaunchItem("com.example.helper"));
    private readonly FakeSetSource _extensions = new(WatchedSet.SystemExtensions, MadeUp.Member("com.example.filter"));
    private readonly InventoryRecord _record;
    private ControlActionTrace? _trace;

    public TamperingHandlerTests() =>
        _record = new InventoryRecord([_launchItems, _extensions], FakeRunningSystem.Verified, _time, new RecordingLogger<InventoryRecord>());

    /// <summary>What the audit trail is told about the last approval. The trail itself is the platform's and is tested there.</summary>
    private ControlActionTrace Audited => _trace ?? throw new InvalidOperationException("Nothing has been approved yet.");

    private async Task<TamperingDto> GetAsync() =>
        (await GetTamperingHandler.Handle(new GetTampering(), _record, _store, CancellationToken.None)).Value;

    private Task<Result<TamperingDto, Error>> ApproveAsync(string digest, ActorDto? actor = null)
    {
        var command = new ApproveMachineBaseline(digest, actor ?? Dashboard);
        _trace = new ControlActionTrace(command);
        return ApproveMachineBaselineHandler.Handle(command, _trace, _record, _store, _time, CancellationToken.None);
    }

    private static WatchedSetDto Set(TamperingDto answer, WatchedSet set) => answer.Sets.Single(entry => entry.Set == set);

    // What a person is shown of an answer, set by set, in values that compare. A member prints none of what it is,
    // so what it is is written out here.
    private static string Shape(TamperingDto answer) => string.Join(
        '\n',
        answer.Sets.Select(set =>
                $"{set.Set} {set.State} {set.Approval} "
                + $"{string.Join(',', set.Members.Select(member => $"{member.Identity}={member.Fingerprint}"))} "
                + $"{string.Join(',', set.Changes.Select(change => $"{change.Kind} {change.Identity} {change.Approved} {change.Now}"))}")
            .Prepend($"{answer.Digest} {answer.ApprovedAt:O}"));

    [Fact]
    public async Task Until_a_baseline_is_approved_every_set_that_was_read_is_listed_and_none_is_approved()
    {
        var answer = await GetAsync();

        Assert.Equal(Start, answer.AsOf);
        Assert.Null(answer.ApprovedAt);
        Assert.Matches("^[0-9a-f]{64}$", answer.Digest);
        Assert.Equal(Enum.GetValues<WatchedSet>(), answer.Sets.Select(set => set.Set));

        var launchItems = Set(answer, WatchedSet.LaunchItems);
        Assert.Equal(SetState.NotApproved, launchItems.State);
        Assert.Equal(("fake:LaunchItems", true, "macOS 27.0.1"), (launchItems.Source, launchItems.Verified, launchItems.VerifiedOn));
        Assert.Equal(
            _launchItems.Members.OrderBy(member => member.Identity).Select(member => new MemberDto(member.Identity.Value, member.Fingerprint.Value)),
            launchItems.Members);
        Assert.Null(launchItems.Approval);
        Assert.Empty(launchItems.Changes);

        var certificates = Set(answer, WatchedSet.TrustedCertificates);
        Assert.Equal((SetState.NotRead, NotReadReason.NoSource), (certificates.State, certificates.NotReadBecause));
        Assert.Empty(certificates.Members);
        Assert.Equal(0, _store.Writes);
    }

    // SECURITY INVARIANT: of two approvals at once, the slower is refused. Each reads the baseline's revision
    // before it reads the sets afresh, and is refused under the store's write lock where another approval was
    // written since: the one that stands is the one that was written first, and the other stores nothing.
    [Fact]
    public async Task Of_two_approvals_at_once_the_slower_is_refused_and_the_other_stands()
    {
        var shown = await GetAsync();
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var slowerMayGoOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var waited = 0;
        _store.BeforeTheStep = () =>
        {
            if (Interlocked.Exchange(ref waited, 1) == 1)
            {
                return Task.CompletedTask;
            }

            reached.SetResult();
            return slowerMayGoOn.Task;
        };

        var slower = ApproveAsync(shown.Digest);
        await reached.Task.WaitAsync(Limit);
        var faster = await ApproveAsync(shown.Digest, new ActorDto(ActorKind.LocalOperator, null, "faster")).WaitAsync(Limit);
        slowerMayGoOn.SetResult();
        var refused = await slower.WaitAsync(Limit);

        Assert.True(faster.IsSuccess);
        Assert.IsType<BaselineApprovedMeanwhileError>(refused.Error);
        Assert.Equal("faster", Set(await GetAsync(), WatchedSet.LaunchItems).Approval!.By);
        Assert.Equal(2, _store.Writes);
    }

    // An approval is dated when it is decided, under the store's write lock, and not before it waited for it.
    [Fact]
    public async Task An_approval_is_dated_as_it_is_decided_and_not_before_it_waited_for_the_store()
    {
        var shown = await GetAsync();
        _store.BeforeTheStep = () =>
        {
            _time.Advance(TimeSpan.FromMinutes(1));
            return Task.CompletedTask;
        };

        var approved = await ApproveAsync(shown.Digest);

        Assert.Equal(Start.AddMinutes(1), Set(approved.Value, WatchedSet.LaunchItems).Approval!.At);
    }

    [Fact]
    public async Task Approving_what_was_shown_stores_it_answers_every_set_as_approved_and_is_audited()
    {
        var shown = await GetAsync();
        _time.Advance(TimeSpan.FromMinutes(3));

        var approved = (await ApproveAsync(shown.Digest)).Value;

        Assert.Equal(2, _store.Writes);
        Assert.Equal(_time.GetUtcNow(), approved.ApprovedAt);
        Assert.Equal(shown.Digest, approved.Digest);
        var launchItems = Set(approved, WatchedSet.LaunchItems);
        Assert.Equal(SetState.AsApproved, launchItems.State);
        Assert.Equal(new SetApprovalDto(_time.GetUtcNow(), "dashboard", "27.0.1"), launchItems.Approval);
        Assert.Equal(SetState.NotRead, Set(approved, WatchedSet.TrustedCertificates).State);
        Assert.Equal(Shape(approved), Shape(await GetAsync()));

        Assert.Equal(Dashboard, Audited.Actor);
        Assert.Equal(ControlActionKind.ApproveMachineBaseline, Audited.Kind);
        Assert.Equal("machine baseline", Audited.Target);
        Assert.Equal(shown.Digest, Audited.RequestedValue);
        Assert.Equal(ApproveMachineBaselineHandler.NeverApproved, Audited.PreviousValue);
        Assert.Equal(ControlOutcome.Succeeded, Audited.Outcome);
    }

    // SECURITY INVARIANT: what is approved is what was looked at. Something that arrived since is not approved
    // unseen: the approval is refused, recorded as refused, and nothing is stored.
    [Fact]
    public async Task An_approval_of_what_was_shown_is_refused_when_something_arrived_since()
    {
        var shown = await GetAsync();
        _launchItems.Members = [.. _launchItems.Members, MadeUp.LaunchItem("com.example.arrived")];

        var refused = await ApproveAsync(shown.Digest);

        Assert.IsType<InventoryNotAsSeenError>(refused.Error);
        Assert.Equal(0, _store.Writes);
        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
        Assert.Equal(new InventoryNotAsSeenError().Message, Audited.Reason);
        Assert.Null((await GetAsync()).ApprovedAt);
    }

    [Fact]
    public async Task Once_approved_what_is_added_removed_or_changed_is_answered_member_by_member()
    {
        await ApproveAsync((await GetAsync()).Digest);
        var helper = MadeUp.LaunchItem("com.example.helper");
        _launchItems.Members = [MadeUp.LaunchItem("com.example.agent", "second"), MadeUp.LaunchItem("com.example.added")];
        await _record.ReadNowAsync(CancellationToken.None);

        var launchItems = Set(await GetAsync(), WatchedSet.LaunchItems);

        Assert.Equal(SetState.Changed, launchItems.State);
        Assert.False(launchItems.WithNewMacOS);
        Assert.Equal(
            [MemberChangeKind.Added, MemberChangeKind.Changed, MemberChangeKind.Removed],
            launchItems.Changes.Select(change => change.Kind));
        var removed = launchItems.Changes[2];
        Assert.Equal(new MemberChangeDto(MemberChangeKind.Removed, helper.Identity.Value, helper.Fingerprint.Value, Now: null), removed);
        Assert.Equal(SetState.AsApproved, Set(await GetAsync(), WatchedSet.SystemExtensions).State);
    }

    // Approving again is recorded with when the baseline was approved before.
    [Fact]
    public async Task Approving_again_records_when_it_was_approved_before()
    {
        await ApproveAsync((await GetAsync()).Digest);
        var first = _time.GetUtcNow();
        _time.Advance(TimeSpan.FromDays(1));
        _launchItems.Members = [MadeUp.LaunchItem("com.example.agent")];

        var shown = (await ApproveAsync((await _record.ReadNowAsync(CancellationToken.None)).Digest)).Value;

        Assert.Equal(first.ToString("O", System.Globalization.CultureInfo.InvariantCulture), Audited.PreviousValue);
        Assert.Equal(SetState.AsApproved, Set(shown, WatchedSet.LaunchItems).State);
        Assert.Single(Set(shown, WatchedSet.LaunchItems).Members);
    }

    [Fact]
    public async Task An_approval_with_a_digest_that_is_no_digest_is_refused_as_a_value_and_recorded()
    {
        var refused = await ApproveAsync("not a digest");

        Assert.IsType<InvalidValueError>(refused.Error);
        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
        Assert.Equal(0, _store.Writes);
    }

    [Fact]
    public async Task An_approval_by_someone_with_no_name_is_refused_and_recorded()
    {
        var refused = await ApproveAsync((await GetAsync()).Digest, new ActorDto(ActorKind.LocalOperator, null, " \n "));

        Assert.IsType<InvalidValueError>(refused.Error);
        Assert.Equal(ControlOutcome.Rejected, Audited.Outcome);
        Assert.Equal(0, _store.Writes);
    }

    // The message names the digest it was shown as what it asked for, and nothing about any member.
    [Fact]
    public void The_approval_is_an_audited_command_aimed_at_the_baseline()
    {
        IControlCommand command = new ApproveMachineBaseline(new string('a', 64), Dashboard);

        Assert.Equal(ControlActionKind.ApproveMachineBaseline, command.ActionKind);
        Assert.Equal(7, (int)ControlActionKind.ApproveMachineBaseline);
        Assert.Equal(ApproveMachineBaseline.Target, command.AuditTarget);
        Assert.Equal(new string('a', 64), command.AuditRequestedValue);
    }
}
