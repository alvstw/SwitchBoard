using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>The baseline: what approving takes, what it refuses, and how each set stands against it.</summary>
public sealed class MachineBaselineTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);
    private static readonly VerifiedVersions OnlyTheOne = VerifiedVersions.Of("27.0.1", "27.0.1");
    private static readonly MacOSVersion Running = MacOSVersion.Create("27.0.1").Value;
    private static readonly Approver Operator = Approver.Create("test-operator").Value;

    private static SetReading Read(WatchedSet set, params Member[] members) => Read(set, Running, members);

    private static SetReading Read(WatchedSet set, Maybe<MacOSVersion> on, params Member[] members) =>
        SetReading.Of(set, members, $"fake:{set}", At, "Made up.").TakenOn(on, OnlyTheOne);

    private static SetReading NotRead(WatchedSet set) =>
        SetReading.NotRead(set, NotReadReason.Refused, $"fake:{set}", At, "Refused.").TakenOn(Running, OnlyTheOne);

    private static Inventory Of(params SetReading[] readings) => Of(Running, readings);

    private static Inventory Of(Maybe<MacOSVersion> on, params SetReading[] readings) => Inventory.From(At, on, readings);

    private static MachineBaseline Approved(Inventory inventory, DateTimeOffset? at = null)
    {
        var baseline = MachineBaseline.NeverApproved();
        Assert.True(baseline.Approve(inventory, inventory.Digest, Operator, at ?? At, baseline.Revision).IsSuccess);
        return baseline;
    }

    private static SetComparison Compared(MachineBaseline baseline, Inventory now, WatchedSet set) =>
        baseline.Compare(now).Single(comparison => comparison.Reading.Set == set);

    // ---- never approved ------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: nothing approves but a person. Until one does, every set that was read is not
    // approved, and nothing of it is a change.
    [Fact]
    public void Where_nothing_was_ever_approved_every_set_that_was_read_is_not_approved_and_nothing_is_a_change()
    {
        var baseline = MachineBaseline.NeverApproved();
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")));

        var comparisons = baseline.Compare(now);

        Assert.Null(baseline.ApprovedAt);
        Assert.Equal(Enum.GetValues<WatchedSet>(), comparisons.Select(comparison => comparison.Reading.Set));
        Assert.Equal(SetState.NotApproved, Compared(baseline, now, WatchedSet.LaunchItems).State);
        Assert.All(comparisons.Where(comparison => comparison.Reading.Set != WatchedSet.LaunchItems), comparison => Assert.Equal(SetState.NotRead, comparison.State));
        Assert.All(comparisons, comparison => Assert.Empty(comparison.Changes));
    }

    // ---- approving -----------------------------------------------------------------------------------------------

    [Fact]
    public void Approving_takes_every_set_that_was_read_as_it_was_read_and_says_what_it_did()
    {
        var baseline = MachineBaseline.NeverApproved();
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("b")), Read(WatchedSet.SystemExtensions));
        var instant = At.AddTicks(TimeSpan.TicksPerMillisecond - 1);

        var approval = baseline.Approve(now, now.Digest, Operator, instant, baseline.Revision).Value;

        Assert.Null(approval.PreviousAt);
        Assert.Equal([WatchedSet.LaunchItems, WatchedSet.SystemExtensions], approval.Approved.Select(set => set.Set));
        Assert.Equal(Enum.GetValues<WatchedSet>().Except([WatchedSet.LaunchItems, WatchedSet.SystemExtensions]), approval.NotRead);

        // When it was approved is kept to the millisecond, as a store keeps it, and is when every member was.
        var launchItems = approval.Approved[0];
        Assert.Equal(At, launchItems.At);
        Assert.Equal(Operator, launchItems.By);
        Assert.Equal(Running, launchItems.On.Value);
        Assert.Equal(["a", "b"], launchItems.Members.Select(member => member.Member.Identity.Value));
        Assert.Equal(2, launchItems.Members.Select(member => member.Id).Distinct().Count());
        Assert.All(launchItems.Members, member => Assert.Equal(7, member.Id.Value.Version));
        Assert.Equal(At, baseline.ApprovedAt);

        Assert.Equal(SetState.AsApproved, Compared(baseline, now, WatchedSet.LaunchItems).State);
        Assert.Equal(SetState.AsApproved, Compared(baseline, now, WatchedSet.SystemExtensions).State);
    }

    // SECURITY INVARIANT: what is approved is what was looked at. An approval that names the digest of another
    // inventory is refused, and changes nothing.
    [Fact]
    public void An_approval_of_an_inventory_that_is_not_the_one_there_now_is_refused_and_changes_nothing()
    {
        var shown = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")));
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("arrived since")));
        var baseline = MachineBaseline.NeverApproved();

        var refused = baseline.Approve(now, shown.Digest, Operator, At, baseline.Revision);

        Assert.IsType<InventoryNotAsSeenError>(refused.Error);
        Assert.Null(baseline.ApprovedAt);
        Assert.Empty(baseline.Sets);
        Assert.Equal(SetState.NotApproved, Compared(baseline, now, WatchedSet.LaunchItems).State);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a digest")]
    [InlineData("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")]
    public void A_digest_that_is_no_digest_is_refused_as_a_value(string? digest)
    {
        var now = Of(Read(WatchedSet.LaunchItems));

        Assert.IsType<InvalidValueError>(MachineBaseline.NeverApproved().Approve(now, digest, Operator, At, MachineBaseline.NeverApproved().Revision).Error);
    }

    // The same digest in capitals names the same bytes, and is still refused: what is not written as it was
    // answered is not guessed at.
    [Fact]
    public void The_digest_in_capitals_is_refused()
    {
        var now = Of(Read(WatchedSet.LaunchItems));

        Assert.True(MachineBaseline.NeverApproved().Approve(now, now.Digest.ToUpperInvariant(), Operator, At, MachineBaseline.NeverApproved().Revision).IsFailure);
    }

    // SECURITY INVARIANT: of two approvals at once, the slower is refused. An approval names the revision of the
    // baseline it read before it read the sets, and is refused where another approval was written since: what
    // was read earlier never takes the place of what was read later.
    [Fact]
    public void An_approval_of_a_baseline_approved_again_since_its_revision_was_read_is_refused_and_changes_nothing()
    {
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")));
        var before = MachineBaseline.NeverApproved().Revision;
        var meanwhile = Approved(now);
        var held = meanwhile.Sets;

        var refused = meanwhile.Approve(now, now.Digest, Operator, At.AddMinutes(1), before);

        Assert.IsType<BaselineApprovedMeanwhileError>(refused.Error);
        Assert.Equal(held, meanwhile.Sets);
        Assert.True(meanwhile.Approve(now, now.Digest, Operator, At.AddMinutes(1), meanwhile.Revision).IsSuccess);
    }

    [Fact]
    public void A_baseline_read_again_has_the_same_revision_and_one_approved_again_has_another()
    {
        var stored = MachineBaseline.Stored([StoredSetOf(WatchedSet.LaunchItems), StoredSetOf(WatchedSet.SystemExtensions)], []);
        var again = MachineBaseline.Stored([StoredSetOf(WatchedSet.SystemExtensions), StoredSetOf(WatchedSet.LaunchItems)], []);
        var revision = stored.Revision;
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")));

        Assert.Equal(revision, again.Revision);
        Assert.Equal(revision.GetHashCode(), again.Revision.GetHashCode());
        Assert.True(stored.Approve(now, now.Digest, Operator, At, revision).IsSuccess);
        Assert.NotEqual(revision, stored.Revision);
        Assert.NotEqual(MachineBaseline.NeverApproved().Revision, revision);
    }

    [Fact]
    public void Where_no_set_could_be_read_there_is_nothing_to_approve()
    {
        var now = Of(NotRead(WatchedSet.LaunchItems));
        var baseline = MachineBaseline.NeverApproved();

        Assert.IsType<NothingReadToApproveError>(baseline.Approve(now, now.Digest, Operator, At, baseline.Revision).Error);
        Assert.Empty(baseline.Sets);
    }

    // A set that could not be read cannot be approved as it is, and keeps what was approved of it before. The
    // ones that were read are approved again, in place of what was.
    [Fact]
    public void Approving_again_replaces_the_sets_that_were_read_and_keeps_those_that_were_not()
    {
        var baseline = Approved(Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")), Read(WatchedSet.SystemExtensions, MadeUp.Member("x"))));
        var later = At.AddDays(1);
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("b")), NotRead(WatchedSet.SystemExtensions));

        var approval = baseline.Approve(now, now.Digest, Approver.Create("dashboard").Value, later, baseline.Revision).Value;

        Assert.Equal(At, approval.PreviousAt);
        Assert.Equal([WatchedSet.LaunchItems], approval.Approved.Select(set => set.Set));
        Assert.Contains(WatchedSet.SystemExtensions, approval.NotRead);
        Assert.Equal(later, baseline.ApprovedAt);

        var launchItems = baseline.Sets.Single(set => set.Set == WatchedSet.LaunchItems);
        Assert.Equal("dashboard", launchItems.By.Value);
        Assert.Equal(["b"], launchItems.Members.Select(member => member.Member.Identity.Value));
        var extensions = baseline.Sets.Single(set => set.Set == WatchedSet.SystemExtensions);
        Assert.Equal((At, "test-operator"), (extensions.At, extensions.By.Value));
    }

    // ---- holding a set against the baseline ----------------------------------------------------------------------

    // SECURITY INVARIANT: a set that could not be read is not as approved, whatever was approved of it.
    [Fact]
    public void A_set_that_was_approved_and_cannot_be_read_now_is_not_read_and_never_as_approved()
    {
        var baseline = Approved(Of(Read(WatchedSet.TrustedCertificates, MadeUp.Member("a"))));
        var now = Of(NotRead(WatchedSet.TrustedCertificates));

        var comparison = Compared(baseline, now, WatchedSet.TrustedCertificates);

        Assert.Equal(SetState.NotRead, comparison.State);
        Assert.True(comparison.Approval.HasValue);
        Assert.Empty(comparison.Changes);
    }

    [Fact]
    public void What_was_added_removed_and_changed_is_each_a_change_in_the_order_of_the_identities()
    {
        var baseline = Approved(Of(Read(WatchedSet.LaunchItems, MadeUp.Member("b"), MadeUp.Member("c"), MadeUp.Member("d"))));
        var now = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("c", "second"), MadeUp.Member("d")));

        var comparison = Compared(baseline, now, WatchedSet.LaunchItems);

        Assert.Equal(SetState.Changed, comparison.State);
        Assert.False(comparison.WithNewMacOS);
        Assert.Equal(
            [(MemberChangeKind.Added, "a"), (MemberChangeKind.Removed, "b"), (MemberChangeKind.Changed, "c")],
            comparison.Changes.Select(change => (change.Kind, change.Identity.Value)));

        var added = comparison.Changes[0];
        Assert.Null(added.Approved);
        Assert.Equal(MadeUp.Member("a").Fingerprint, added.Now);
        var removed = comparison.Changes[1];
        Assert.Equal(MadeUp.Member("b").Fingerprint, removed.Approved);
        Assert.Null(removed.Now);
        var changed = comparison.Changes[2];
        Assert.Equal(MadeUp.Member("c").Fingerprint, changed.Approved);
        Assert.Equal(MadeUp.Member("c", "second").Fingerprint, changed.Now);
    }

    // SECURITY INVARIANT: a set stands as approved only as read on a version its source was verified on.
    // Elsewhere it is unverified, and a change is a change wherever it is seen.
    [Theory]
    [InlineData("27.1")]
    [InlineData(null)]
    public void A_set_read_where_its_source_was_not_verified_is_never_as_approved_and_a_change_is_still_a_change(string? version)
    {
        var on = version is null ? Maybe<MacOSVersion>.None : MacOSVersion.Create(version).Value;
        var baseline = Approved(Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a")), Read(WatchedSet.SystemExtensions, MadeUp.Member("x"))));
        var now = Of(on, Read(WatchedSet.LaunchItems, on, MadeUp.Member("a")), Read(WatchedSet.SystemExtensions, on, MadeUp.Member("y")));

        Assert.Equal(SetState.Unverified, Compared(baseline, now, WatchedSet.LaunchItems).State);
        Assert.Equal(SetState.Changed, Compared(baseline, now, WatchedSet.SystemExtensions).State);
    }

    // That the versions differ is said, and nothing more: it is no evidence that the update made the change, and
    // the change stands as one, with every member that changed, as it would on the version it was approved on.
    [Fact]
    public void A_change_on_another_version_of_macOS_than_the_set_was_approved_on_says_so_and_is_a_change_all_the_same()
    {
        var baseline = Approved(Of(Read(WatchedSet.SystemExtensions, MadeUp.Member("x"))));
        var updated = MacOSVersion.Create("27.1").Value;

        var after = Compared(baseline, Of(updated, Read(WatchedSet.SystemExtensions, updated, MadeUp.Member("x", "updated"))), WatchedSet.SystemExtensions);
        var same = Compared(baseline, Of(Read(WatchedSet.SystemExtensions, MadeUp.Member("x", "updated"))), WatchedSet.SystemExtensions);
        var untold = Compared(baseline, Of(Maybe<MacOSVersion>.None, Read(WatchedSet.SystemExtensions, Maybe<MacOSVersion>.None, MadeUp.Member("x", "updated"))), WatchedSet.SystemExtensions);
        var unchanged = Compared(baseline, Of(updated, Read(WatchedSet.SystemExtensions, updated, MadeUp.Member("x"))), WatchedSet.SystemExtensions);

        Assert.Equal((SetState.Changed, true), (after.State, after.WithNewMacOS));
        Assert.Equal((SetState.Changed, false), (same.State, same.WithNewMacOS));
        Assert.Equal((SetState.Changed, false), (untold.State, untold.WithNewMacOS));
        Assert.False(unchanged.WithNewMacOS);
        Assert.NotEmpty(after.Changes);
        Assert.Equal(same.Changes, after.Changes);
    }

    // ---- what the store holds ------------------------------------------------------------------------------------

    // Each set's approval has an identity of its own, as the store keys it, and a member names the one it is of.
    private static string ApprovalOf(WatchedSet set) => $"01900000-0000-7000-8000-{(int)set:D12}";

    private static StoredSet StoredSetOf(WatchedSet set, string? on = "27.0.1") => new(ApprovalOf(set), (int)set, At, "test-operator", on is not null, on);

    private static StoredMember StoredMemberOf(WatchedSet set, Member member) =>
        new(Guid.CreateVersion7(At).ToString("D"), ApprovalOf(set), member.Identity.Value, member.Fingerprint.Value);

    private static readonly string LaunchItemsApproval = ApprovalOf(WatchedSet.LaunchItems);

    [Fact]
    public void What_the_store_holds_whole_is_taken_as_approved()
    {
        var stored = MachineBaseline.Stored(
            [StoredSetOf(WatchedSet.LaunchItems)],
            [StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("b")), StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a"))]);

        var set = Assert.Single(stored.Sets);
        Assert.Equal((WatchedSet.LaunchItems, At, "test-operator", Running), (set.Set, set.At, set.By.Value, set.On.Value));
        Assert.Equal(["a", "b"], set.Members.Select(member => member.Member.Identity.Value));
        Assert.Equal(0, stored.NotUnderstood);
        Assert.Equal(SetState.AsApproved, Compared(stored, Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("b"))), WatchedSet.LaunchItems).State);
    }

    // SECURITY INVARIANT: what is stored is input, not truth. A set of which anything is not understood is not
    // approved, and its members with it: it then stands not approved, and never as approved.
    public static TheoryData<StoredSet> SetsNotUnderstood => new()
    {
        new StoredSet(LaunchItemsApproval, null, At, "test-operator", false, null),
        new StoredSet(LaunchItemsApproval, 99, At, "test-operator", false, null),
        new StoredSet(LaunchItemsApproval, -1, At, "test-operator", false, null),
        new StoredSet(LaunchItemsApproval, (long)int.MaxValue + 1 + (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, null, "test-operator", false, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, null, false, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, " \u0007 ", false, null),
        new StoredSet("not the identity of anything at all", (int)WatchedSet.LaunchItems, At, "test-operator", false, null),

        // A name is held as an approval writes it, or it is not understood: never cleaned, trimmed, or cut.
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, " test-operator", false, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, "test\u0007operator", false, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, new string('a', TamperingConsts.MaxApproverLength + 1), false, null),

        // A version held is a version, and one that is there and cannot be read is not the same as none.
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, "test-operator", true, "twenty-seven"),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, "test-operator", true, null),
        new StoredSet(LaunchItemsApproval, (int)WatchedSet.LaunchItems, At, "test-operator", false, "27.0.1"),

        // An identity is in the form the model makes one, and of its version, or it is not one.
        new StoredSet(Guid.Empty.ToString("D"), (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
        new StoredSet(Guid.NewGuid().ToString("D"), (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
        new StoredSet(MadeAt(At).ToUpperInvariant(), (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
        new StoredSet($"{{{MadeAt(At)}}}", (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
        new StoredSet(WithVariant(MadeAt(At), 'c'), (int)WatchedSet.LaunchItems, At, "test-operator", false, null),
    };

    // An identity as the model makes one, in lowercase hexadecimal; none of them is made of digits alone.
    private static string MadeAt(DateTimeOffset at)
    {
        while (true)
        {
            var made = Guid.CreateVersion7(at).ToString("D");
            if (made.Any(char.IsAsciiLetterLower))
            {
                return made;
            }
        }
    }

    private static string WithVariant(string id, char variant) => $"{id[..19]}{variant}{id[20..]}";

    [Theory]
    [MemberData(nameof(SetsNotUnderstood))]
    public void A_stored_set_that_is_not_understood_whole_is_not_approved(StoredSet row)
    {
        var member = StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a")) with { SetId = row.Id };
        var stored = MachineBaseline.Stored([row], [member]);

        Assert.Empty(stored.Sets);
        Assert.Equal(2, stored.NotUnderstood);
        Assert.Equal(SetState.NotApproved, Compared(stored, Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"))), WatchedSet.LaunchItems).State);
    }

    [Fact]
    public void Two_rows_for_one_set_leave_the_set_not_approved()
    {
        var second = StoredSetOf(WatchedSet.LaunchItems) with { Id = ApprovalOf(WatchedSet.SystemExtensions) };
        var stored = MachineBaseline.Stored([StoredSetOf(WatchedSet.LaunchItems), second], []);

        Assert.Empty(stored.Sets);
        Assert.Equal(2, stored.NotUnderstood);
    }

    [Fact]
    public void A_set_that_holds_no_version_was_approved_where_the_version_could_not_be_told()
    {
        var stored = MachineBaseline.Stored([StoredSetOf(WatchedSet.LaunchItems, on: null)], []);

        Assert.False(Assert.Single(stored.Sets).On.HasValue);
        Assert.Equal(0, stored.NotUnderstood);
    }

    // SECURITY INVARIANT: a member of which anything is not understood is not approved. It then shows as added,
    // and never as approved.
    public static TheoryData<StoredMember> MembersNotUnderstood => new()
    {
        new StoredMember(null, LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember("not a uuid", LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(Guid.CreateVersion7(At).ToString("D"), LaunchItemsApproval, null, MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(Guid.CreateVersion7(At).ToString("D"), LaunchItemsApproval, "a\u202e", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(Guid.CreateVersion7(At).ToString("D"), LaunchItemsApproval, "a", null),
        new StoredMember(Guid.CreateVersion7(At).ToString("D"), LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value.ToUpperInvariant()),
        new StoredMember(Guid.Empty.ToString("D"), LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(Guid.NewGuid().ToString("D"), LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(MadeAt(At).ToUpperInvariant(), LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
        new StoredMember(WithVariant(MadeAt(At), '0'), LaunchItemsApproval, "a", MadeUp.Member("a").Fingerprint.Value),
    };

    [Theory]
    [MemberData(nameof(MembersNotUnderstood))]
    public void A_stored_member_that_is_not_understood_whole_is_not_approved_and_shows_as_added(StoredMember row)
    {
        var stored = MachineBaseline.Stored([StoredSetOf(WatchedSet.LaunchItems)], [row]);

        Assert.Empty(Assert.Single(stored.Sets).Members);
        Assert.Equal(1, stored.NotUnderstood);
        var comparison = Compared(stored, Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"))), WatchedSet.LaunchItems);
        Assert.Equal((SetState.Changed, MemberChangeKind.Added), (comparison.State, Assert.Single(comparison.Changes).Kind));
    }

    // Two rows under one identity cannot be told apart, and neither is taken.
    [Fact]
    public void Every_stored_member_that_shares_an_identity_with_another_is_not_approved()
    {
        var stored = MachineBaseline.Stored(
            [StoredSetOf(WatchedSet.LaunchItems)],
            [
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a")),
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a", "second")),
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("b")),
            ]);

        Assert.Equal(["b"], Assert.Single(stored.Sets).Members.Select(member => member.Member.Identity.Value));
        Assert.Equal(2, stored.NotUnderstood);
    }

    // SECURITY INVARIANT: every row that shares an identity with another is not approved, whatever else is wrong
    // with either. One of them not understood does not make the other the member that was approved.
    [Theory]
    [InlineData("not a fingerprint")]
    [InlineData(null)]
    public void A_stored_member_that_shares_its_identity_with_a_row_not_understood_is_not_approved(string? fingerprint)
    {
        var stored = MachineBaseline.Stored(
            [StoredSetOf(WatchedSet.LaunchItems)],
            [
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a")),
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a")) with { Fingerprint = fingerprint },
                StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("b")),
            ]);

        Assert.Equal(["b"], Assert.Single(stored.Sets).Members.Select(member => member.Member.Identity.Value));
        Assert.Equal(2, stored.NotUnderstood);
        var comparison = Compared(stored, Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("b"))), WatchedSet.LaunchItems);
        Assert.Equal((SetState.Changed, MemberChangeKind.Added, "a"), (comparison.State, Assert.Single(comparison.Changes).Kind, comparison.Changes[0].Identity.Value));
    }

    [Fact]
    public void Members_of_a_set_that_has_no_row_and_members_of_no_set_are_approved_of_nothing()
    {
        var stored = MachineBaseline.Stored(
            [],
            [StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member("a")), new StoredMember(Guid.CreateVersion7(At).ToString("D"), null, "b", MadeUp.Member("b").Fingerprint.Value)]);

        Assert.Empty(stored.Sets);
        Assert.Equal(2, stored.NotUnderstood);
    }

    // More than a reading holds is more than an approval could have written.
    [Fact]
    public void A_stored_set_with_more_members_than_a_reading_holds_is_not_approved()
    {
        var members = Enumerable.Range(0, TamperingConsts.MostMembers + 1)
            .Select(index => StoredMemberOf(WatchedSet.LaunchItems, MadeUp.Member($"member {index:D5}")))
            .ToList();

        var stored = MachineBaseline.Stored([StoredSetOf(WatchedSet.LaunchItems)], members);

        Assert.Empty(stored.Sets);
        Assert.Equal(TamperingConsts.MostMembers + 2, stored.NotUnderstood);
    }
}
