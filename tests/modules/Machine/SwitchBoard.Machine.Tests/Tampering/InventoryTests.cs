using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Tampering;

/// <summary>A reading of one watched set, and the inventory of every set with its digest.</summary>
public sealed class InventoryTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 12, 8, 0, 0, TimeSpan.Zero);
    private static readonly VerifiedVersions OnlyTheOne = VerifiedVersions.Of("27.0.1", "27.0.1");
    private static readonly Maybe<MacOSVersion> Verified = MacOSVersion.Create("27.0.1").Value;

    private static SetReading Read(WatchedSet set, params Member[] members) =>
        SetReading.Of(set, members, $"fake:{set}", At, "Made up.").TakenOn(Verified, OnlyTheOne);

    private static Inventory Of(params SetReading[] readings) => Inventory.From(At, Verified, readings);

    // ---- a reading -----------------------------------------------------------------------------------------------

    [Fact]
    public void A_reading_holds_its_members_in_the_order_of_their_identities()
    {
        var reading = Read(WatchedSet.LaunchItems, MadeUp.Member("c"), MadeUp.Member("a"), MadeUp.Member("b"));

        Assert.True(reading.IsRead);
        Assert.Equal(["a", "b", "c"], reading.Members.Select(member => member.Identity.Value));
    }

    // Two members under one identity could not be told apart, and whichever were approved would be chance.
    [Fact]
    public void Two_members_under_one_identity_are_no_reading()
    {
        Assert.Throws<ArgumentException>(() => Read(WatchedSet.LaunchItems, MadeUp.Member("a", "one"), MadeUp.Member("a", "two")));
    }

    [Fact]
    public void A_reading_holds_no_more_members_than_its_limit()
    {
        var most = Enumerable.Range(0, TamperingConsts.MostMembers).Select(index => MadeUp.Member($"member {index:D5}")).ToArray();

        Assert.Equal(TamperingConsts.MostMembers, Read(WatchedSet.LaunchItems, most).Members.Count);
        Assert.Throws<ArgumentException>(() => Read(WatchedSet.LaunchItems, [.. most, MadeUp.Member("one more")]));
    }

    // SECURITY INVARIANT: a set that cannot be read holds no member, so that nothing it held the last time is
    // taken for what it holds now.
    [Fact]
    public void A_set_that_was_not_read_holds_no_member_and_says_why()
    {
        var reading = SetReading.NotRead(WatchedSet.TrustedCertificates, NotReadReason.Refused, "fake:certificates", At, "Refused.");

        Assert.False(reading.IsRead);
        Assert.Empty(reading.Members);
        Assert.Equal(NotReadReason.Refused, reading.NotReadBecause);
        Assert.Throws<ArgumentOutOfRangeException>(() => SetReading.NotRead(WatchedSet.LaunchItems, (NotReadReason)99, "fake", At, "No."));
        Assert.Throws<ArgumentOutOfRangeException>(() => SetReading.Of((WatchedSet)99, [], "fake", At, "No."));
    }

    // SECURITY INVARIANT: a reading of a set is verified only on evidence: taken on a version its source was
    // verified on. One nobody took, and one taken where the version could not be told, is not.
    [Fact]
    public void A_reading_is_verified_only_where_it_was_taken_on_a_version_its_source_was_verified_on()
    {
        var reading = SetReading.Of(WatchedSet.LaunchItems, [MadeUp.Member("a")], "fake", At, "Made up.");

        Assert.False(reading.Verified);
        Assert.True(reading.TakenOn(Verified, OnlyTheOne).Verified);
        Assert.Equal("Made up.", reading.TakenOn(Verified, OnlyTheOne).Detail);

        var later = reading.TakenOn(MacOSVersion.Create("27.1").Value, OnlyTheOne);
        Assert.False(later.Verified);
        Assert.StartsWith("Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1.", later.Detail, StringComparison.Ordinal);

        var untold = reading.TakenOn(Maybe<MacOSVersion>.None, OnlyTheOne);
        Assert.False(untold.Verified);
        Assert.StartsWith("Read on a macOS whose version could not be told.", untold.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void A_reading_in_a_log_line_says_which_set_and_how_many_and_nothing_of_its_members()
    {
        var reading = Read(WatchedSet.LaunchItems, MadeUp.LaunchItem("com.example.agent"));

        Assert.Equal("LaunchItems: 1 members", reading.ToString());
    }

    // ---- the inventory -------------------------------------------------------------------------------------------

    // A set nothing read is in the inventory as not read: left out, it would look like nothing had changed.
    [Fact]
    public void The_inventory_holds_every_set_once_in_order_and_one_nothing_read_is_not_read()
    {
        var inventory = Of(Read(WatchedSet.SystemExtensions), Read(WatchedSet.LaunchItems));

        Assert.Equal(Enum.GetValues<WatchedSet>(), inventory.Readings.Select(reading => reading.Set));
        Assert.True(inventory.Of(WatchedSet.LaunchItems).IsRead);
        Assert.Equal(NotReadReason.NoSource, inventory.Of(WatchedSet.TrustedCertificates).NotReadBecause);
        Assert.Throws<ArgumentException>(() => Of(Read(WatchedSet.LaunchItems), Read(WatchedSet.LaunchItems)));
    }

    [Fact]
    public void The_digest_is_a_sha_256_and_the_same_sets_read_again_have_the_same_one()
    {
        var first = Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("b")));
        var again = Inventory.From(
            At.AddMinutes(15),
            MacOSVersion.Create("27.1").Value,
            [SetReading.Of(WatchedSet.LaunchItems, [MadeUp.Member("b"), MadeUp.Member("a")], "elsewhere", At.AddMinutes(15), "Other words.")]);

        Assert.Matches("^[0-9a-f]{64}$", first.Digest);

        // When it was read, where, in what words, and whether it is verified are not what an approval takes.
        Assert.Equal(first.Digest, again.Digest);
    }

    // SECURITY INVARIANT: an inventory that differs in anything an approval would take has another digest.
    [Fact]
    public void Anything_an_approval_would_take_changes_the_digest()
    {
        var digests = new[]
        {
            Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"))),
            Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a", "second"))),
            Of(Read(WatchedSet.LaunchItems, MadeUp.Member("b"))),
            Of(Read(WatchedSet.LaunchItems, MadeUp.Member("a"), MadeUp.Member("b"))),
            Of(Read(WatchedSet.LaunchItems)),
            Of(),
            Of(Read(WatchedSet.SystemExtensions, MadeUp.Member("a"))),
        }.Select(inventory => inventory.Digest).ToList();

        Assert.Equal(digests.Count, digests.Distinct(StringComparer.Ordinal).Count());
    }

    // Each identity is written with its length, so that where one ends and the next begins cannot be moved.
    // SECURITY INVARIANT: what an inventory holds cannot be changed after its digest is made. Its readings, and
    // each reading's members, are held where nothing that is handed them can add, remove, or replace one, even
    // by casting them to what they might be: what is approved is then what the digest was made of.
    [Fact]
    public void What_an_inventory_holds_cannot_be_changed_after_its_digest_is_made()
    {
        var reading = Read(WatchedSet.LaunchItems, MadeUp.Member("b"), MadeUp.Member("a"));
        var inventory = Of(reading);
        var digest = inventory.Digest;
        var approved = Assert.Single(MachineBaseline.NeverApproved().Approve(inventory, digest, Approver.Create("test-operator").Value, At, MachineBaseline.NeverApproved().Revision).Value.Approved);

        Unchangeable(inventory.Of(WatchedSet.LaunchItems).Members, MadeUp.Member("c"));
        Unchangeable(SetReading.NotRead(WatchedSet.SystemExtensions, NotReadReason.Refused, "fake", At, "Refused.").Members, MadeUp.Member("c"));
        Unchangeable(inventory.Readings, Read(WatchedSet.LaunchItems));
        Unchangeable(approved.Members, approved.Members[0]);

        Assert.Equal(["a", "b"], inventory.Of(WatchedSet.LaunchItems).Members.Select(member => member.Identity.Value));
        Assert.Equal(digest, inventory.Digest);
    }

    private static void Unchangeable<T>(IReadOnlyList<T> held, T another)
    {
        Assert.False(held is List<T>, "It is a list anyone it is handed can change.");
        Assert.False(held is T[] && held.Count > 0, "It is an array anyone it is handed can change.");
        if (held is ICollection<T> collection)
        {
            Assert.True(collection.IsReadOnly);
            Assert.Throws<NotSupportedException>(() => collection.Add(another));
            Assert.Throws<NotSupportedException>(collection.Clear);
        }

        if (held is IList<T> { Count: > 0 } list)
        {
            Assert.Throws<NotSupportedException>(() => list[0] = another);
            Assert.Throws<NotSupportedException>(() => list.RemoveAt(0));
        }
    }

    [Fact]
    public void Identities_that_run_together_the_same_way_do_not_share_a_digest()
    {
        var fingerprint = Fingerprint.Of("same"u8);
        Member Named(string identity) => new(MemberIdentity.Create(identity).Value, fingerprint);

        var split = Inventory.From(At, Verified, [Read(WatchedSet.LaunchItems, Named("ab"), Named("c"))]);
        var other = Inventory.From(At, Verified, [Read(WatchedSet.LaunchItems, Named("a"), Named("bc"))]);

        Assert.NotEqual(split.Digest, other.Digest);
    }
}
