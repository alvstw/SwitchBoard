using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Domain;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// What the owner approved of this Mac's watched sets: for each set, its members as they were, when, by whom, and
/// on which macOS. It is the one place an approval is kept. Approving is the one way it changes, and nothing
/// approves but a person: until one does, every set it is held against is not approved.
/// </summary>
public sealed class MachineBaseline : AggregateRoot<MachineBaselineId>
{
    private readonly Dictionary<WatchedSet, ApprovedSet> _sets;

    private MachineBaseline(Dictionary<WatchedSet, ApprovedSet> sets, int notUnderstood)
        : base(MachineBaselineId.TheOnly)
    {
        _sets = sets;
        NotUnderstood = notUnderstood;
    }

    /// <summary>What is approved, one entry for each set that ever was, in the order a person reads them.</summary>
    public IReadOnlyList<ApprovedSet> Sets => [.. _sets.Values.OrderBy(set => set.Set)];

    /// <summary>When a set was last approved, or null when none ever was.</summary>
    public DateTimeOffset? ApprovedAt => _sets.Count > 0 ? _sets.Values.Max(set => set.At) : null;

    /// <summary>
    /// How many of the rows the store held were not understood, and were not taken as approved. Nonzero means
    /// that the store was written around its own checks.
    /// </summary>
    public int NotUnderstood { get; }

    /// <summary>The baseline where nothing was ever approved.</summary>
    public static MachineBaseline NeverApproved() => new([], notUnderstood: 0);

    // SECURITY INVARIANT: what is stored is input, not truth. The store is a file, and whoever can write it can put
    // anything in a row. Nothing in it is taken as approved unless all of it is understood, and what is not
    // understood is dropped and never guessed at: a set that is not, is not approved, and its members with it; a
    // member that is not, and every member that shares an identity with another, is not approved. What is
    // dropped then shows as not approved, or as added, and never as what was approved.
    /// <summary>
    /// The baseline as the store holds it, believed in nothing: a set or a member is taken only where every value
    /// of it is one, and is left out otherwise. Two rows for one set leave the set out, and a member belongs to the
    /// approval its row names, or to nothing.
    /// </summary>
    public static MachineBaseline Stored(IReadOnlyCollection<StoredSet> sets, IReadOnlyCollection<StoredMember> members)
    {
        ArgumentNullException.ThrowIfNull(sets);
        ArgumentNullException.ThrowIfNull(members);

        var notUnderstood = members.Count(member => member.SetId is null);
        var kept = new Dictionary<WatchedSet, ApprovedSet>();
        var membersOf = members
            .Where(member => member.SetId is not null)
            .GroupBy(member => member.SetId!, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.ToList(), StringComparer.Ordinal);

        foreach (var rows in sets.GroupBy(set => set.Set))
        {
            var alone = rows.Count() == 1;
            foreach (var row in rows)
            {
                var held = row.Id is { } id && membersOf.Remove(id, out var theirs) ? theirs : [];
                if (alone && SetOf(row, held).TryGetValue(out var approved))
                {
                    kept.Add(approved.Set, approved);
                    notUnderstood += held.Count - approved.Members.Count;
                }
                else
                {
                    notUnderstood += 1 + held.Count;
                }
            }
        }

        // Members of an approval that has no row of its own were approved of nothing.
        notUnderstood += membersOf.Values.Sum(orphans => orphans.Count);
        return new MachineBaseline(kept, notUnderstood);
    }

    /// <summary>
    /// Takes what is on this Mac now as approved, set by set. Every set that was read is approved as it was read,
    /// replacing what was approved of it before; a set that could not be read keeps what was approved of it, or
    /// stays not approved. It names the digest of the inventory whoever approves was shown, and is refused when
    /// that is not the inventory it is approving.
    /// </summary>
    public Result<BaselineApproval, Error> Approve(Inventory now, string? digest, Approver by, DateTimeOffset at)
    {
        ArgumentNullException.ThrowIfNull(now);
        ArgumentNullException.ThrowIfNull(by);

        if (!Fingerprint.IsDigest(digest))
        {
            return new InvalidValueError(
                $"The digest is the one the watched sets were answered with: {TamperingConsts.DigestLength} characters of lowercase hexadecimal.");
        }

        // SECURITY INVARIANT: what is approved is what was looked at. The sets are read again on their own, and
        // something may arrive between a person looking and a person approving; approving then would approve it
        // unseen. So an approval names the digest of what it was shown, and is refused unless the inventory it
        // would take is that one, member for member.
        if (!string.Equals(digest, now.Digest, StringComparison.Ordinal))
        {
            return new InventoryNotAsSeenError();
        }

        var read = now.Readings.Where(reading => reading.IsRead).ToList();
        if (read.Count == 0)
        {
            return new NothingReadToApproveError();
        }

        var previousAt = ApprovedAt;
        var instant = ToTheMillisecond(at);
        var approved = new List<ApprovedSet>(read.Count);
        foreach (var reading in read)
        {
            var set = new ApprovedSet(
                ApprovedSetId.New(instant),
                reading.Set,
                instant,
                by,
                now.RunningOn,
                [.. reading.Members.Select(member => new ApprovedMember(ApprovedMemberId.New(instant), member))]);
            _sets[reading.Set] = set;
            approved.Add(set);
        }

        return new BaselineApproval(
            previousAt,
            approved,
            [.. now.Readings.Where(reading => !reading.IsRead).Select(reading => reading.Set)]);
    }

    /// <summary>Holds every set of the inventory against what was approved of it, in the inventory's order.</summary>
    public IReadOnlyList<SetComparison> Compare(Inventory now)
    {
        ArgumentNullException.ThrowIfNull(now);

        return [.. now.Readings.Select(reading => Compare(reading, now.RunningOn))];
    }

    private SetComparison Compare(SetReading reading, Maybe<MacOSVersion> runningOn)
    {
        var approval = _sets.TryGetValue(reading.Set, out var set) ? Maybe.From(set) : Maybe<ApprovedSet>.None;

        // SECURITY INVARIANT: a set that could not be read is not as approved. Nothing is said of it against the
        // baseline, so that a source that is refused, gone, or slow never stands for a set nobody touched.
        if (!reading.IsRead)
        {
            return new SetComparison(reading, SetState.NotRead, approval, [], withNewMacOS: false);
        }

        if (!approval.TryGetValue(out var approved))
        {
            return new SetComparison(reading, SetState.NotApproved, approval, [], withNewMacOS: false);
        }

        var changes = Differences(approved.Members, reading.Members);
        if (changes.Count == 0)
        {
            // SECURITY INVARIANT: a set stands as approved only as read on a version of macOS its source was
            // verified on. Elsewhere it is shown as it is, and is never counted as approved. A change is shown
            // wherever it is seen.
            return new SetComparison(reading, reading.Verified ? SetState.AsApproved : SetState.Unverified, approval, [], withNewMacOS: false);
        }

        var withNewMacOS = approved.On.TryGetValue(out var then) && runningOn.TryGetValue(out var running) && then != running;
        return new SetComparison(reading, SetState.Changed, approval, changes, withNewMacOS);
    }

    private static List<MemberChange> Differences(IReadOnlyList<ApprovedMember> approved, IReadOnlyList<Member> now)
    {
        var was = approved.ToDictionary(member => member.Member.Identity.Value, member => member.Member.Fingerprint, StringComparer.Ordinal);
        var changes = new List<MemberChange>();

        foreach (var member in now)
        {
            if (!was.Remove(member.Identity.Value, out var fingerprint))
            {
                changes.Add(new MemberChange(MemberChangeKind.Added, member.Identity, Approved: null, member.Fingerprint));
            }
            else if (fingerprint != member.Fingerprint)
            {
                changes.Add(new MemberChange(MemberChangeKind.Changed, member.Identity, fingerprint, member.Fingerprint));
            }
        }

        changes.AddRange(approved
            .Where(member => was.ContainsKey(member.Member.Identity.Value))
            .Select(member => new MemberChange(MemberChangeKind.Removed, member.Member.Identity, member.Member.Fingerprint, Now: null)));

        return [.. changes.OrderBy(change => change.Identity)];
    }

    private static Maybe<ApprovedSet> SetOf(StoredSet stored, List<StoredMember> held)
    {
        if (!Guid.TryParseExact(stored.Id, "D", out var id)
            || stored.Set is not { } number
            || number is < int.MinValue or > int.MaxValue
            || !Enum.IsDefined((WatchedSet)number)
            || stored.At is not { } at
            || !Approver.Create(stored.By).TryGetValue(out var by)
            || held.Count > TamperingConsts.MostMembers)
        {
            return Maybe<ApprovedSet>.None;
        }

        // A version that is not one was not told, and a change is then never said to have come with an update.
        var on = stored.On is not null && MacOSVersion.Create(stored.On).TryGetValue(out var version) ? Maybe.From(version) : Maybe<MacOSVersion>.None;

        var understood = new List<ApprovedMember>(held.Count);
        foreach (var row in held)
        {
            if (MemberOf(row).TryGetValue(out var member))
            {
                understood.Add(member);
            }
        }

        var once = understood
            .GroupBy(member => member.Member.Identity.Value, StringComparer.Ordinal)
            .Where(group => group.Count() == 1)
            .Select(group => group.Single())
            .OrderBy(member => member.Member.Identity)
            .ToList();

        return new ApprovedSet(new ApprovedSetId(id), (WatchedSet)number, at, by, on, once);
    }

    private static Maybe<ApprovedMember> MemberOf(StoredMember row) =>
        Guid.TryParseExact(row.Id, "D", out var id)
        && MemberIdentity.Create(row.Identity).TryGetValue(out var identity)
        && Fingerprint.Create(row.Fingerprint).TryGetValue(out var fingerprint)
            ? new ApprovedMember(new ApprovedMemberId(id), new Member(identity, fingerprint))
            : Maybe<ApprovedMember>.None;

    // When a set was approved is kept to the millisecond and no finer, which is what a store keeps: whoever
    // approves is then answered with exactly what the next reading says.
    private static DateTimeOffset ToTheMillisecond(DateTimeOffset at) =>
        new(at.UtcTicks - (at.UtcTicks % TimeSpan.TicksPerMillisecond), TimeSpan.Zero);
}

/// <summary>
/// What an approval came to: when a set was approved before it, or null when none ever was; the sets it approved,
/// as they now are; and the sets it could not, which keep what was approved of them before.
/// </summary>
public sealed record BaselineApproval(DateTimeOffset? PreviousAt, IReadOnlyList<ApprovedSet> Approved, IReadOnlyList<WatchedSet> NotRead);
