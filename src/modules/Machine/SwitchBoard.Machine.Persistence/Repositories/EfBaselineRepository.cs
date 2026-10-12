using System.Globalization;
using System.Text;
using System.Text.Unicode;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.Persistence.Configurations;

namespace SwitchBoard.Machine.Persistence.Repositories;

/// <summary>What one reading of a set's row gives: each value, or nothing where what is there cannot be one.</summary>
internal sealed class StoredSetRow
{
    public string? Id { get; set; }

    public long? Set { get; set; }

    public long? At { get; set; }

    /// <summary>The bytes of the name, as the store holds them.</summary>
    public byte[]? By { get; set; }

    /// <summary>Whether a version is there at all, whatever it is.</summary>
    public bool OnHeld { get; set; }

    /// <summary>The bytes of the version, as the store holds them.</summary>
    public byte[]? On { get; set; }
}

/// <summary>What one reading of a member's row gives: each value, or nothing where what is there cannot be one.</summary>
internal sealed class StoredMemberRow
{
    public string? Id { get; set; }

    public string? SetId { get; set; }

    /// <summary>The bytes of the identity, as the store holds them.</summary>
    public byte[]? Identity { get; set; }

    public string? Fingerprint { get; set; }
}

internal sealed class EfBaselineRepository(MachineDbContext dbContext) : IBaselineRepository
{
    /// <summary>The most rows of approved sets that are read: far more than there are sets, and no more.</summary>
    internal const int MostSetRows = 64;

    private const string NotRead = "The baseline was not read";
    private const string NotApproved = "Nothing was approved";

    /// <summary>The most members written by one statement. Each takes three values, well within what one statement may take.</summary>
    internal const int MembersInOneStatement = 200;

    /// <summary>The most rows of approved members that are read: every set full, and no more.</summary>
    internal static readonly int MostMemberRows = TamperingConsts.MostMembers * Enum.GetValues<WatchedSet>().Length;

    // SECURITY INVARIANT: the rows are read as input. Whoever can write the file can put anything in a column, and a
    // number too large, a fraction, a text too long, or bytes must neither make the baseline impossible to read, and
    // so impossible to approve again, nor be converted into a value it does not say. So the store is asked for each
    // value only where it is of the kind and the size the table says, and answers with nothing everywhere else. Where
    // a column may hold nothing, whether it holds anything is asked apart, so that what is there and of another kind
    // is never taken for nothing. What comes back is bounded by its count as well, one row past the most there can be,
    // so that a store holding more is known to. The model then takes as approved only what it understands whole. The
    // tables refuse such values too; this is for rows written around their checks.
    private static readonly string ReadSets =
        "SELECT "
        + $"{Checked(BaselineTables.IsId(BaselineTables.Id), BaselineTables.Id, nameof(StoredSetRow.Id))}, "
        + $"{Checked(BaselineTables.IsSet(BaselineTables.WatchedSet), BaselineTables.WatchedSet, nameof(StoredSetRow.Set))}, "
        + $"{Checked(BaselineTables.IsInstant(BaselineTables.ApprovedAt), BaselineTables.ApprovedAt, nameof(StoredSetRow.At))}, "
        + $"{CheckedBytes(BaselineTables.Bounded(BaselineTables.ApprovedBy, TamperingConsts.MaxApproverLength), BaselineTables.ApprovedBy, nameof(StoredSetRow.By))}, "
        + $"{BaselineTables.ApprovedOn} IS NOT NULL AS \"{nameof(StoredSetRow.OnHeld)}\", "
        + $"{CheckedBytes(BaselineTables.Bounded(BaselineTables.ApprovedOn, BaselineTables.MaxVersionLength), BaselineTables.ApprovedOn, nameof(StoredSetRow.On))} "
        + string.Create(CultureInfo.InvariantCulture, $"FROM {BaselineTables.Sets} LIMIT {MostSetRows + 1}");

    private static readonly string ReadMembers =
        "SELECT "
        + $"{Checked(BaselineTables.IsId(BaselineTables.Id), BaselineTables.Id, nameof(StoredMemberRow.Id))}, "
        + $"{Checked(BaselineTables.IsId(BaselineTables.SetId), BaselineTables.SetId, nameof(StoredMemberRow.SetId))}, "
        + $"{CheckedBytes(BaselineTables.Bounded(BaselineTables.Identity, TamperingConsts.MaxIdentityLength), BaselineTables.Identity, nameof(StoredMemberRow.Identity))}, "
        + $"{Checked(BaselineTables.IsFingerprint(BaselineTables.Fingerprint), BaselineTables.Fingerprint, nameof(StoredMemberRow.Fingerprint))} "
        + string.Create(CultureInfo.InvariantCulture, $"FROM {BaselineTables.Members} LIMIT {MostMemberRows + 1}");

    // Every value is a parameter; the names are this project's own constants. What was approved of a set before
    // goes whole: its members by name, and not only by the store's cascade, and every row that says it is of
    // that set, whatever else it holds.
    private const string ForgetSet =
        $"DELETE FROM {BaselineTables.Members} WHERE {BaselineTables.SetId} IN (SELECT {BaselineTables.Id} FROM {BaselineTables.Sets} WHERE {BaselineTables.WatchedSet} = @set); "
        + $"DELETE FROM {BaselineTables.Sets} WHERE {BaselineTables.WatchedSet} = @set";

    private const string WriteSet =
        $"INSERT INTO {BaselineTables.Sets} ({BaselineTables.Id}, {BaselineTables.WatchedSet}, {BaselineTables.ApprovedAt}, {BaselineTables.ApprovedBy}, {BaselineTables.ApprovedOn}) "
        + "VALUES (@id, @set, @at, @by, @on)";

    private const string WriteMembers =
        $"INSERT INTO {BaselineTables.Members} ({BaselineTables.Id}, {BaselineTables.SetId}, {BaselineTables.Identity}, {BaselineTables.Fingerprint}) VALUES ";

    public async Task<Result<MachineBaseline, Error>> GetAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await ReadWholeAsync(cancellationToken);
        }
        catch (SqliteException refused)
        {
            if (await dbContext.AsExpectedAsync(refused, NotRead) is { } failed)
            {
                return failed;
            }

            throw;
        }
    }

    public async Task<Result<TResult, Error>> ApproveAsync<TResult>(
        Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
        CancellationToken cancellationToken)
    {
        try
        {
            return await ApproveInOneStepAsync(approve, cancellationToken);
        }
        catch (SqliteException refused)
        {
            // The step was taken back as it ended: nothing of the approval is stored.
            if (await dbContext.AsExpectedAsync(refused, NotApproved) is { } failed)
            {
                return failed;
            }

            throw;
        }
    }

    private async Task<Result<MachineBaseline, Error>> ReadWholeAsync(CancellationToken cancellationToken)
    {
        // Inside the step an approval holds, the read is part of that step, and of the moment it holds.
        if (dbContext.Database.CurrentTransaction is not null)
        {
            return await ReadAsync(cancellationToken);
        }

        // SECURITY INVARIANT: the baseline is read whole or not at all. Its sets and their members are read of
        // one moment, so that an approval another program writes meanwhile is all of what is read or none of it.
        // The step reads the moment its first statement saw, whatever is written after it: in the store's
        // write-ahead log, it holds up no writer and no other reader.
        await dbContext.Database.OpenConnectionAsync(cancellationToken);
        try
        {
            await using var moment = ((SqliteConnection)dbContext.Database.GetDbConnection()).BeginTransaction(deferred: true);
            await using var step = await dbContext.Database.UseTransactionAsync(moment, cancellationToken);

            var read = await ReadAsync(cancellationToken);
            await moment.CommitAsync(CancellationToken.None);
            return read;
        }
        finally
        {
            await dbContext.Database.CloseConnectionAsync();
        }
    }

    private async Task<Result<MachineBaseline, Error>> ReadAsync(CancellationToken cancellationToken)
    {
        var sets = await dbContext.Database.SqlQueryRaw<StoredSetRow>(ReadSets).ToListAsync(cancellationToken);
        var members = await dbContext.Database.SqlQueryRaw<StoredMemberRow>(ReadMembers).ToListAsync(cancellationToken);

        // SECURITY INVARIANT: a store that holds more than a baseline can is not read. What was read of it is
        // never taken for all there is, so nothing in it is approved, and no approval is written over it.
        if (sets.Count > MostSetRows || members.Count > MostMemberRows)
        {
            return new BaselineNotWholeError();
        }

        return MachineBaseline.Stored(
            [.. sets.Select(row => new StoredSet(row.Id, row.Set, row.At is { } at ? DateTimeOffset.FromUnixTimeMilliseconds(at) : null, TextOf(row.By), row.OnHeld, TextOf(row.On)))],
            [.. members.Select(row => new StoredMember(row.Id, row.SetId, TextOf(row.Identity), row.Fingerprint))]);
    }

    // SECURITY INVARIANT: a stored text is the text its bytes are, or nothing. The store reads a byte that is no
    // character as the replacement character, and the tables can bound a text but cannot say that its bytes are
    // text. So a name, a version, and an identity are read as bytes and decoded strictly: bytes that are not text
    // whole are not understood, and a replacement character that was written stays apart from one a decoder puts
    // in. A key and a fingerprint are read as text: their checks let through only bytes that are those characters.
    private static string? TextOf(byte[]? stored) =>
        stored is not null && Utf8.IsValid(stored) ? Encoding.UTF8.GetString(stored) : null;

    private async Task<Result<TResult, Error>> ApproveInOneStepAsync<TResult>(
        Func<MachineBaseline, Result<(BaselineApproval Approval, TResult Result), Error>> approve,
        CancellationToken cancellationToken)
    {
        // The store's write lock is taken as the step begins, and held until it ends. Whatever else approves, in
        // this program or in another, does it before this reads or after this has written.
        await using var step = await dbContext.Database.BeginTransactionAsync(cancellationToken);

        var baseline = await GetAsync(cancellationToken);
        var decided = baseline.Bind(approve);

        // SECURITY INVARIANT: a set that was approved is stored whole, in place of what was stored of it: its
        // row, and every member it holds, and none it does not. Nothing of the approval before is left among the
        // members of the one now, and a set that was not read is not touched.
        if (decided.TryGetValue(out var done))
        {
            foreach (var set in done.Approval.Approved)
            {
                await WriteAsync(set);
            }
        }

        await step.CommitAsync(CancellationToken.None);
        return decided.Map(outcome => outcome.Result);
    }

    // Once the approval has been decided the step is finished whatever the caller does, so that what is stored
    // and what the audit trail records as done agree.
    private async Task WriteAsync(ApprovedSet set)
    {
        await dbContext.Database.ExecuteSqlRawAsync(ForgetSet, [SetParameter(set)], CancellationToken.None);

        object[] row =
        [
            ApprovalParameter(set),
            SetParameter(set),
            new SqliteParameter("@at", SqliteType.Integer) { Value = set.At.ToUnixTimeMilliseconds() },
            new SqliteParameter("@by", SqliteType.Text) { Value = set.By.Value },
            new SqliteParameter("@on", SqliteType.Text) { Value = set.On.TryGetValue(out var on) ? on.ToString() : DBNull.Value },
        ];
        await dbContext.Database.ExecuteSqlRawAsync(WriteSet, row, CancellationToken.None);

        foreach (var members in set.Members.Chunk(MembersInOneStatement))
        {
            var statement = new StringBuilder(WriteMembers);
            var values = new List<object>(1 + (3 * members.Length)) { ApprovalParameter(set) };
            for (var index = 0; index < members.Length; index++)
            {
                statement.Append(CultureInfo.InvariantCulture, $"{(index > 0 ? ", " : string.Empty)}(@i{index}, @id, @n{index}, @f{index})");
                values.Add(new SqliteParameter($"@i{index}", SqliteType.Text) { Value = members[index].Id.ToString() });
                values.Add(new SqliteParameter($"@n{index}", SqliteType.Text) { Value = members[index].Member.Identity.Value });
                values.Add(new SqliteParameter($"@f{index}", SqliteType.Text) { Value = members[index].Member.Fingerprint.Value });
            }

            await dbContext.Database.ExecuteSqlRawAsync(statement.ToString(), values, CancellationToken.None);
        }
    }

    private static SqliteParameter SetParameter(ApprovedSet set) => new("@set", SqliteType.Integer) { Value = (int)set.Set };

    private static SqliteParameter ApprovalParameter(ApprovedSet set) => new("@id", SqliteType.Text) { Value = set.Id.ToString() };

    private static string Checked(string check, string column, string name) => $"CASE WHEN {check} THEN {column} END AS \"{name}\"";

    private static string CheckedBytes(string check, string column, string name) => $"CASE WHEN {check} THEN CAST({column} AS BLOB) END AS \"{name}\"";
}
