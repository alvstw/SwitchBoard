using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Platform.Persistence;
using static SwitchBoard.Persistence.Tests.TestStore;

namespace SwitchBoard.Persistence.Tests;

public sealed class MachinePersistenceTests
{
    [Fact]
    public async Task EmptyStoreHasNeverBeenApproved()
    {
        using var store = await TestStore.CreateAsync();
        var repository = new SqliteMachineBaselineRepository(store.Location);
        Assert.Equivalent(MachineBaseline.NeverApproved(), (await repository.GetCurrentAsync()).Value, strict: true);
    }

    [Fact]
    public async Task ApprovalPreservesEveryIdentityFingerprintAndTheExactAnchorAcrossReopen()
    {
        using var store = await TestStore.CreateAsync();
        var approved = Approve(store);
        Succeeded(await new SqliteMachineBaselineRepository(store.Location).SaveAsync(approved));

        var loaded = (await new SqliteMachineBaselineRepository(store.Location).GetCurrentAsync()).Value;
        Assert.Equal(approved.Id, loaded.Id);
        Assert.Equal(0, loaded.NotUnderstood);
        Assert.Equal(approved.ApprovedAt, loaded.ApprovedAt);
        Assert.Equal(approved.Sets.Select(s => s.Set), loaded.Sets.Select(s => s.Set));
        foreach (var (expected, actual) in approved.Sets.Zip(loaded.Sets))
        {
            Assert.Equal(expected.Id, actual.Id);
            Assert.Equal(expected.At, actual.At);
            Assert.Equal(expected.By, actual.By);
            Assert.Equal(expected.On, actual.On);
            Assert.Equal(expected.Members, actual.Members);
        }
        Assert.Equal(approved.ComputeAnchorDigest(), loaded.ComputeAnchorDigest());
    }

    [Theory]
    [InlineData("UPDATE machine_baseline_members SET fingerprint = 'z' || substr(fingerprint, 2) WHERE member_identity = 'item-1'")]
    [InlineData("UPDATE machine_baseline_members SET member_identity = 'prefix' || char(0) || 'suffix' WHERE member_identity = 'item-1'")]
    [InlineData("UPDATE machine_baseline_members SET member_identity = CAST(x'80' AS TEXT) WHERE member_identity = 'item-1'")]
    [InlineData("UPDATE machine_baseline_members SET set_id = '01900000-0000-7000-8000-000000000001' WHERE member_identity = 'item-1'")]
    public async Task MalformedOrOrphanedMembersAreCountedAndCannotBeSavedAsApproved(string tamper)
    {
        using var store = await TestStore.CreateAsync();
        var repository = new SqliteMachineBaselineRepository(store.Location);
        var approved = Approve(store);
        Succeeded(await repository.SaveAsync(approved));
        using (var db = store.Open())
        {
            db.Execute("PRAGMA foreign_keys = OFF");
            db.Execute(tamper);
            Assert.Equal(1, db.Changes);
        }

        var damaged = (await repository.GetCurrentAsync()).Value;
        Assert.Equal(1, damaged.NotUnderstood);
        Assert.Equal(approved.Sets[0].Members[1], Assert.Single(damaged.Sets[0].Members));
        Assert.Equal(approved.Sets[1].Members, damaged.Sets[1].Members);
        Assert.NotEqual(approved.ComputeAnchorDigest(), damaged.ComputeAnchorDigest());
        Assert.IsType<InvalidBaselineError>((await repository.SaveAsync(damaged)).Error);
        Assert.Equal(1, (await repository.GetCurrentAsync()).Value.NotUnderstood);
    }

    [Fact]
    public async Task EightSetsAnd4096MembersPerSetFitButANinthSetAndTruncatedApprovalAreRefused()
    {
        using var store = await TestStore.CreateAsync();
        var repository = new SqliteMachineBaselineRepository(store.Location);
        var readings = Enum.GetValues<WatchedSet>().Select(set => SetReading.Of(set,
            set == WatchedSet.LaunchItems ? Enumerable.Range(1, 4096).Select(Member).ToArray() : [Member(1)],
            "fixture", store.Now, "read"));
        var inventory = Inventory.From(store.Now, null, readings);
        var baseline = MachineBaseline.Approve(inventory, inventory.Digest, "operator", store.Clock).Value.Baseline;
        Succeeded(await repository.SaveAsync(baseline));
        var loaded = (await repository.GetCurrentAsync()).Value;
        Assert.Equal(8, loaded.Sets.Count);
        Assert.Equal(4096, loaded.Sets[0].Members.Count);
        Assert.Equal(baseline.ComputeAnchorDigest(), loaded.ComputeAnchorDigest());

        var ninth = Assert.Throws<StoreException>(() => store.Execute("""
            INSERT INTO machine_baseline_sets (id, watched_set, approved_at_utc, approved_by)
            SELECT '01900000-0000-7000-8000-000000000002', 9, approved_at_utc, approved_by
            FROM machine_baseline_sets WHERE watched_set = 1
            """));
        Assert.IsType<ConflictError>(ninth.Error);
        store.Execute("""
            INSERT INTO machine_baseline_members (id, set_id, member_identity, fingerprint)
            SELECT '01900000-0000-7000-8000-000000000003', set_id, 'overflow', fingerprint
            FROM machine_baseline_members WHERE member_identity = 'item-4096'
            """);
        var damaged = (await repository.GetCurrentAsync()).Value;
        Assert.Equal(4098, damaged.NotUnderstood);
        Assert.Equal(7, damaged.Sets.Count);
        Assert.DoesNotContain(damaged.Sets, s => s.Set == WatchedSet.LaunchItems);
        Assert.IsType<InvalidBaselineError>((await repository.SaveAsync(damaged)).Error);
    }

    private static MachineBaseline Approve(TestStore store)
    {
        var inventory = Inventory.From(store.Now, MacOSVersion.Create("15.2.1").Value,
        [
            SetReading.Of(WatchedSet.LaunchItems, [Member(2), Member(1)], "fixture", store.Now, "read"),
            SetReading.Of(WatchedSet.SystemExtensions, [Member(3)], "fixture", store.Now, "read")
        ]);
        return MachineBaseline.Approve(inventory, inventory.Digest, "operator", store.Clock).Value.Baseline;
    }

    private static WatchedMember Member(int index) =>
        new(MemberIdentity.Create($"item-{index}").Value, Fingerprint.Create($"{index:x64}").Value);
}
