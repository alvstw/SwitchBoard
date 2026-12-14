using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Domain.Tampering;

/// <summary>
/// Approved baseline aggregate root covering the 8 watched macOS persistence and trust sets,
/// with untrusted stored-row validation, seen-digest approval, and deterministic root-anchor digest computation.
/// </summary>
public sealed class MachineBaseline
{
    private readonly Dictionary<WatchedSet, ApprovedSet> _sets;

    private MachineBaseline(MachineBaselineId id, Dictionary<WatchedSet, ApprovedSet> sets, int notUnderstood)
    {
        Id = id;
        _sets = sets;
        NotUnderstood = notUnderstood;
    }

    public MachineBaselineId Id { get; }

    public IReadOnlyList<ApprovedSet> Sets => [.. _sets.Values.OrderBy(static set => set.Set)];

    public DateTimeOffset? ApprovedAt => _sets.Count > 0 ? _sets.Values.Max(static set => set.At) : null;

    public int NotUnderstood { get; }

    public static MachineBaseline NeverApproved() => new(default, [], notUnderstood: 0);

    public static Result<(MachineBaseline Baseline, MachineBaselineApprovedEvent Event)> Approve(
        Inventory inventory,
        Fingerprint seenDigest,
        string approvedBy,
        TimeProvider clock) =>
        Approve(inventory, seenDigest, approvedBy, clock, previous: null);

    public static Result<(MachineBaseline Baseline, MachineBaselineApprovedEvent Event)> Approve(
        Inventory inventory,
        Fingerprint seenDigest,
        string approvedBy,
        TimeProvider clock,
        MachineBaseline? previous)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(seenDigest);
        ArgumentNullException.ThrowIfNull(clock);

        var approverResult = Approver.Create(approvedBy);
        if (approverResult.IsFailure)
        {
            return approverResult.Error;
        }

        // SECURITY INVARIANT: PRES-MACHINE-READERS
        // Seen-digest approval prevents approving unseen drift occurring between display and confirmation.
        if (!string.Equals(seenDigest.Value, inventory.Digest.Value, StringComparison.Ordinal))
        {
            return new InventoryNotAsSeenError();
        }

        var read = inventory.Readings.Where(static reading => reading.IsRead).ToList();
        if (read.Count == 0)
        {
            return new NothingReadToApproveError();
        }

        // SECURITY INVARIANT: INV-ROOT-ANCHORS
        // Never silently carry over unread sets from an older baseline or drop prior coverage;
        // every approved baseline commits the exact read sets verified by the operator's seen digest.
        if (previous is not null)
        {
            var readSetIds = read.Select(static reading => reading.Set).ToHashSet();
            if (previous._sets.Keys.Any(existing => !readSetIds.Contains(existing)))
            {
                return new ConflictError("Cannot approve baseline while a previously approved watched set was not read.");
            }
        }

        var approver = approverResult.Value;
        var instant = ToTheMillisecond(clock.GetUtcNow());
        var baselineId = MachineBaselineId.New(clock);
        var nextSets = new Dictionary<WatchedSet, ApprovedSet>(read.Count);

        foreach (var reading in read)
        {
            var set = new ApprovedSet(
                ApprovedSetId.New(instant),
                reading.Set,
                instant,
                approver,
                inventory.RunningOn,
                [.. reading.Members.Select(member => new ApprovedMember(ApprovedMemberId.New(instant), member))]);
            nextSets[reading.Set] = set;
        }

        var baseline = new MachineBaseline(baselineId, nextSets, notUnderstood: 0);
        var anchorDigest = baseline.ComputeAnchorDigest();
        var approvedEvent = new MachineBaselineApprovedEvent(baselineId, anchorDigest, approver.Value, instant);
        return (baseline, approvedEvent);
    }

    public static Result<MachineBaseline> Rehydrate(
        MachineBaselineId id,
        IReadOnlyCollection<ApprovedSet> sets,
        int notUnderstood = 0)
    {
        ArgumentNullException.ThrowIfNull(sets);

        if (id.Value == Guid.Empty)
        {
            return new InvalidBaselineError("Baseline identity must not be empty.", nameof(id));
        }

        if (notUnderstood < 0)
        {
            return new InvalidBaselineError("NotUnderstood count must not be negative.", nameof(notUnderstood));
        }

        var map = new Dictionary<WatchedSet, ApprovedSet>(sets.Count);
        foreach (var set in sets)
        {
            if (set is null)
            {
                return new InvalidBaselineError("Approved set entry must not be null.", nameof(sets));
            }

            if (!Enum.IsDefined(set.Set))
            {
                return new InvalidBaselineError($"Unknown watched set '{set.Set}'.", nameof(sets));
            }

            if (set.Id.Value == Guid.Empty)
            {
                return new InvalidBaselineError($"Approved set '{set.Set}' has an empty identity.", nameof(sets));
            }

            if (set.Members.Count > TamperingLimits.MostMembers)
            {
                return new InvalidBaselineError(
                    $"Approved set '{set.Set}' exceeds {TamperingLimits.MostMembers} members.",
                    nameof(sets));
            }

            var seenMembers = new HashSet<string>(StringComparer.Ordinal);
            foreach (var member in set.Members)
            {
                if (member is null || member.Id.Value == Guid.Empty)
                {
                    return new InvalidBaselineError(
                        $"Approved set '{set.Set}' contains a member with an empty identity.",
                        nameof(sets));
                }

                if (!seenMembers.Add(member.Member.Identity.Value))
                {
                    return new InvalidBaselineError(
                        $"Approved set '{set.Set}' contains duplicate member identities.",
                        nameof(sets));
                }
            }

            if (!map.TryAdd(set.Set, set))
            {
                return new InvalidBaselineError($"Duplicate approved set entry for '{set.Set}'.", nameof(sets));
            }
        }

        return new MachineBaseline(id, map, notUnderstood);
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Stored rows are treated as untrusted input. Anything malformed, duplicated, or orphaned
    // is dropped and counted in NotUnderstood rather than guessed at.
    public static MachineBaseline Stored(
        IReadOnlyCollection<StoredSet> sets,
        IReadOnlyCollection<StoredMember> members) =>
        Stored(default, sets, members);

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Stored rows are treated as untrusted input. Anything malformed, duplicated, or orphaned
    // is dropped and counted in NotUnderstood rather than guessed at.
    public static MachineBaseline Stored(
        MachineBaselineId id,
        IReadOnlyCollection<StoredSet> sets,
        IReadOnlyCollection<StoredMember> members)
    {
        ArgumentNullException.ThrowIfNull(sets);
        ArgumentNullException.ThrowIfNull(members);

        var notUnderstood = members.Count(static member => member.SetId is null);
        var kept = new Dictionary<WatchedSet, ApprovedSet>();
        var membersOf = members
            .Where(static member => member.SetId is not null)
            .GroupBy(static member => member.SetId!, StringComparer.Ordinal)
            .ToDictionary(static group => group.Key, static group => group.ToList(), StringComparer.Ordinal);

        foreach (var rows in sets.GroupBy(static set => set.Set))
        {
            var alone = rows.Count() == 1;
            foreach (var row in rows)
            {
                var held = row.Id is { } rowId && membersOf.Remove(rowId, out var theirs) ? theirs : [];
                if (alone && TryParseApprovedSet(row, held, out var approved))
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

        notUnderstood += membersOf.Values.Sum(static orphans => orphans.Count);
        return new MachineBaseline(id, kept, notUnderstood);
    }

    public IReadOnlyList<SetComparison> Compare(Inventory now)
    {
        ArgumentNullException.ThrowIfNull(now);

        return [.. now.Readings.Select(reading => CompareSet(reading, now.RunningOn))];
    }

    // SECURITY INVARIANT: INV-ROOT-ANCHORS
    // Computes deterministic SHA-256 digest over the exact canonical watched-set content (matching Inventory.Digest)
    // with zero random UUIDs or timestamps, so the operator CLI verifies ComputedAnchorDigest == --seen-digest
    // before pinning it directly with SwitchBoard.Root over local.sock.
    public Fingerprint ComputeAnchorDigest()
    {
        using var digest = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        foreach (var watchedSet in Enum.GetValues<WatchedSet>().Order())
        {
            WriteInt32(digest, (int)watchedSet);
            if (!_sets.TryGetValue(watchedSet, out var set))
            {
                WriteInt32(digest, -1);
                continue;
            }

            WriteInt32(digest, set.Members.Count);
            foreach (var member in set.Members)
            {
                WriteLengthPrefixedUtf8(digest, member.Member.Identity.Value);
                digest.AppendData(Convert.FromHexString(member.Member.Fingerprint.Value));
            }
        }

        return Fingerprint.Create(Convert.ToHexStringLower(digest.GetHashAndReset())).Value;
    }

    private SetComparison CompareSet(SetReading reading, MacOSVersion? runningOn)
    {
        var approval = _sets.GetValueOrDefault(reading.Set);

        // SECURITY INVARIANT: PRES-MACHINE-READERS
        // An unread set never stands as approved.
        if (!reading.IsRead)
        {
            return new SetComparison(reading, SetState.NotRead, approval, [], WithNewMacOS: false);
        }

        if (approval is null)
        {
            return new SetComparison(reading, SetState.NotApproved, null, [], WithNewMacOS: false);
        }

        var changes = Differences(approval.Members, reading.Members);
        if (changes.Count == 0)
        {
            // SECURITY INVARIANT: PRES-MACHINE-READERS
            // Unverified readings never stand AsApproved.
            return new SetComparison(
                reading,
                reading.Verified ? SetState.AsApproved : SetState.Unverified,
                approval,
                [],
                WithNewMacOS: false);
        }

        var withNewMacOS = approval.On is { } then && runningOn is not null && then != runningOn;
        return new SetComparison(reading, SetState.Changed, approval, changes, withNewMacOS);
    }

    private static List<MemberChange> Differences(IReadOnlyList<ApprovedMember> approved, IReadOnlyList<WatchedMember> now)
    {
        var was = approved.ToDictionary(
            static member => member.Member.Identity.Value,
            static member => member.Member.Fingerprint,
            StringComparer.Ordinal);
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
            .Select(static member => new MemberChange(
                MemberChangeKind.Removed,
                member.Member.Identity,
                member.Member.Fingerprint,
                Now: null)));

        return [.. changes.OrderBy(static change => change.Identity)];
    }

    private static bool TryParseApprovedSet(StoredSet stored, List<StoredMember> held, [NotNullWhen(true)] out ApprovedSet? approved)
    {
        approved = null;

        if (!Guid.TryParseExact(stored.Id, "D", out var id)
            || !ApprovedSetId.Create(id).TryGetValue(out var setId)
            || stored.Set is not { } number
            || number is < int.MinValue or > int.MaxValue
            || !Enum.IsDefined((WatchedSet)(int)number)
            || stored.At is not { } at
            || !Approver.Create(stored.By).TryGetValue(out var by)
            || held.Count > TamperingLimits.MostMembers)
        {
            return false;
        }

        var on = stored.On is not null && MacOSVersion.Create(stored.On).TryGetValue(out var version)
            ? version
            : null;

        var understood = new List<ApprovedMember>(held.Count);
        foreach (var row in held)
        {
            if (TryParseApprovedMember(row, out var member))
            {
                understood.Add(member);
            }
        }

        var once = understood
            .GroupBy(static member => member.Member.Identity.Value, StringComparer.Ordinal)
            .Where(static group => group.Count() == 1)
            .Select(static group => group.Single())
            .OrderBy(static member => member.Member.Identity)
            .ToList();

        approved = new ApprovedSet(setId, (WatchedSet)(int)number, at, by, on, once);
        return true;
    }

    private static bool TryParseApprovedMember(StoredMember row, [NotNullWhen(true)] out ApprovedMember? approvedMember)
    {
        approvedMember = null;
        if (!Guid.TryParseExact(row.Id, "D", out var id)
            || !ApprovedMemberId.Create(id).TryGetValue(out var memberId)
            || !MemberIdentity.Create(row.Identity).TryGetValue(out var identity)
            || !Fingerprint.Create(row.Fingerprint).TryGetValue(out var fingerprint))
        {
            return false;
        }

        approvedMember = new ApprovedMember(memberId, new WatchedMember(identity, fingerprint));
        return true;
    }

    private static DateTimeOffset ToTheMillisecond(DateTimeOffset at) =>
        new(at.UtcTicks - (at.UtcTicks % TimeSpan.TicksPerMillisecond), TimeSpan.Zero);

    private static void WriteInt32(IncrementalHash digest, int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(buffer, value);
        digest.AppendData(buffer);
    }

    private static void WriteInt64(IncrementalHash digest, long value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(buffer, value);
        digest.AppendData(buffer);
    }

    private static void WriteLengthPrefixedUtf8(IncrementalHash digest, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        WriteInt32(digest, bytes.Length);
        digest.AppendData(bytes);
    }
}
