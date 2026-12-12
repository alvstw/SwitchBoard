using System.Globalization;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Machine.Persistence;

/// <summary>Reads one consistent snapshot and replaces the entire approved baseline atomically.</summary>
public sealed class SqliteMachineBaselineRepository(IStorageLocation location) : IMachineBaselineRepository
{
    private const int MaxSets = 8;
    private const string UtcFormat = "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'";

    public ValueTask<Result<MachineBaseline>> GetCurrentAsync(CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Read(cancellationToken));

    public ValueTask<UnitResult> SaveAsync(MachineBaseline baseline, CancellationToken cancellationToken = default) =>
        ValueTask.FromResult(Save(baseline, cancellationToken));

    private Result<MachineBaseline> Read(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var db = new SqliteConnection(location.StoreFilePath);
            db.Execute("BEGIN;");
            var sets = new List<StoredSet>();
            var members = new List<StoredMember>();
            var id = ReadMetadata(db, out var invalidMetadata);

            // SECURITY INVARIANT: PRES-MACHINE-READERS
            // Read both tables independently so orphaned members reach Stored as well.
            // Allow one excess row per set for diagnosis. Never approve a truncated snapshot.
            using (var rows = db.Prepare("""
                SELECT id, watched_set, approved_at_utc, approved_by, approved_on_macos
                FROM machine_baseline_sets;
                """))
            {
                while (rows.Read())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (sets.Count >= MaxSets * 2)
                    {
                        return new InvalidBaselineError("Too many stored baseline sets to read safely.");
                    }

                    sets.Add(ReadSet(rows));
                }
            }

            using (var rows = db.Prepare("""
                SELECT id, set_id, member_identity, fingerprint FROM machine_baseline_members;
                """))
            {
                while (rows.Read())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (members.Count >= MaxSets * (TamperingLimits.MostMembers + 1))
                    {
                        return new InvalidBaselineError("Too many stored baseline members to read safely.");
                    }

                    members.Add(new StoredMember(rows.Text(0, 36), rows.Text(1, 36),
                        rows.Text(2, TamperingLimits.MaxIdentityLength), rows.Text(3, TamperingLimits.DigestLength)));
                }
            }

            db.Execute("COMMIT;");
            if (sets.Count == 0)
            {
                return MachineBaseline.NeverApproved();
            }

            if (invalidMetadata)
            {
                // Stored has no metadata row type. Count an unreadable singleton once, without
                // inventing an identity or attaching it to any real watched set.
                sets.Add(new StoredSet(null, null, null, null, null));
            }

            return MachineBaseline.Stored(id, sets, members);
        }
        catch (SqliteException)
        {
            return new UnavailableError("The machine baseline could not be read.");
        }
    }

    private static MachineBaselineId ReadMetadata(SqliteConnection db, out bool invalid)
    {
        using var row = db.Prepare("SELECT id, baseline_id, updated_at_utc FROM machine_baseline_meta;");
        invalid = false;
        if (!row.Read())
        {
            return default;
        }

        if (row.Integer(0) == 1 && Guid.TryParseExact(row.Text(1, 36), "D", out var value)
            && MachineBaselineId.Create(value).TryGetValue(out var id)
            && ReadUtc(row, 2) is not null && !row.Read())
        {
            return id;
        }

        invalid = true;
        return default;
    }

    private static StoredSet ReadSet(SqliteStatement row)
    {
        var by = row.Text(3, 512);
        var on = row.Text(4, 64);
        // A corrupt version must not look like a genuine SQL NULL. Likewise do not
        // silently clean or truncate a stored approver into a different name.
        var valid = (row.IsNull(4) || (MacOSVersion.Create(on).TryGetValue(out var version) && version.ToString() == on))
            && Approver.Create(by).TryGetValue(out var approver) && approver.Value == by;
        return new StoredSet(row.Text(0, 36), row.Integer(1), ReadUtc(row, 2), valid ? by : null, on);
    }

    private static DateTimeOffset? ReadUtc(SqliteStatement row, int column) =>
        DateTimeOffset.TryParseExact(row.Text(column, 28), UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var timestamp)
            ? timestamp
            : null;

    private UnitResult Save(MachineBaseline baseline, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var db = new SqliteConnection(location.StoreFilePath);
            db.Execute("BEGIN IMMEDIATE;");
            var sets = baseline.Sets;
            if (baseline.Id.Value == Guid.Empty || baseline.NotUnderstood != 0 || sets.Count is 0 or > MaxSets
                || baseline.ApprovedAt is not { } updated
                || sets.Any(static set => set.At.Offset != TimeSpan.Zero || set.Members.Count > TamperingLimits.MostMembers))
            {
                return new InvalidBaselineError("Only a complete, bounded baseline with UTC approvals can be saved.");
            }

            var expectedMembers = sets.ToDictionary(static set => (long)set.Set, static set => set.Members.Count);
            db.Execute("DELETE FROM machine_baseline_members;");
            db.Execute("DELETE FROM machine_baseline_sets;");
            db.Execute("DELETE FROM machine_baseline_meta;");

            using (var meta = db.Prepare("""
                INSERT INTO machine_baseline_meta (id, baseline_id, updated_at_utc) VALUES (1, ?1, ?2);
                """))
            {
                meta.Bind(1, baseline.Id.ToString());
                meta.Bind(2, updated.ToString(UtcFormat, CultureInfo.InvariantCulture));
                meta.Insert();
            }

            InsertSets(db, sets, cancellationToken);
            if (!CountsMatch(db, expectedMembers))
            {
                return new InvalidBaselineError("Stored row counts do not match the approved baseline.");
            }

            cancellationToken.ThrowIfCancellationRequested();
            db.Execute("COMMIT;");
            return UnitResult.Success();
        }
        catch (SqliteException)
        {
            return new UnavailableError("The machine baseline could not be saved.");
        }
    }

    private static bool CountsMatch(SqliteConnection db, Dictionary<long, int> expectedMembers)
    {
        if (db.Scalar("SELECT count(*) FROM machine_baseline_meta;") != 1
            || db.Scalar("SELECT count(*) FROM machine_baseline_members;") != expectedMembers.Values.Sum())
        {
            return false;
        }

        using var counts = db.Prepare("""
            SELECT s.watched_set, (SELECT count(*) FROM machine_baseline_members AS m WHERE m.set_id = s.id)
            FROM machine_baseline_sets AS s;
            """);
        while (counts.Read())
        {
            if (counts.Integer(0) is not { } set || !expectedMembers.Remove(set, out var expected)
                || counts.Integer(1) != expected)
            {
                return false;
            }
        }

        return expectedMembers.Count == 0;
    }

    private static void InsertSets(SqliteConnection db, IReadOnlyList<ApprovedSet> sets, CancellationToken cancellationToken)
    {
        using var insertSet = db.Prepare("""
            INSERT INTO machine_baseline_sets (id, watched_set, approved_at_utc, approved_by, approved_on_macos)
            VALUES (?1, ?2, ?3, ?4, ?5);
            """);
        using var insertMember = db.Prepare("""
            INSERT INTO machine_baseline_members (id, set_id, member_identity, fingerprint)
            VALUES (?1, ?2, ?3, ?4);
            """);
        foreach (var set in sets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var setId = set.Id.ToString();
            insertSet.Bind(1, setId);
            insertSet.Bind(2, (int)set.Set);
            insertSet.Bind(3, set.At.ToString(UtcFormat, CultureInfo.InvariantCulture));
            insertSet.Bind(4, set.By.Value);
            insertSet.Bind(5, set.On?.ToString());
            insertSet.Insert();

            foreach (var member in set.Members)
            {
                cancellationToken.ThrowIfCancellationRequested();
                insertMember.Bind(1, member.Id.ToString());
                insertMember.Bind(2, setId);
                insertMember.Bind(3, member.Member.Identity.Value);
                insertMember.Bind(4, member.Member.Fingerprint.Value);
                insertMember.Insert();
            }
        }
    }
}
