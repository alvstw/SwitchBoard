using System.Text.Json;
using CSharpFunctionalExtensions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;
using SwitchBoard.Platform.Persistence.Configurations;
using SwitchBoard.Platform.Persistence.Storage;

namespace SwitchBoard.Platform.Persistence.Repositories;

internal sealed class EfAccessTokenRepository(SwitchBoardDbContext dbContext) : IAccessTokenRepository
{
    private const string Table = AccessTokenConfiguration.Table;
    private const string Id = AccessTokenConfiguration.Id;

    // What decides whether a token is dead, of every token, and nothing else of it: the upkeep has no use for
    // a name, a permission, or a digest, and is handed none. The tokens are few: what an administrator issued,
    // and what has died within the retention.
    private static readonly string ReadEnds =
        $"SELECT CASE WHEN typeof({Id}) = 'text' THEN {Id} END, {DirectStatements.AsInstant(AccessTokenConfiguration.ExpiresAt)}, {DirectStatements.AsInstant(AccessTokenConfiguration.RevokedAt)} FROM {Table}";

    // One statement for the whole set, by the primary key. The identities travel as one value, a list, so the
    // statement is the same however many they are.
    private const string RemoveThese = $"DELETE FROM {Table} WHERE {Id} IN (SELECT value FROM json_each(@ids))";

    public async Task<Maybe<AccessToken>> FindAsync(AccessTokenId id, CancellationToken cancellationToken) =>
        Maybe.From(await dbContext.AccessTokens.FirstOrDefaultAsync(token => token.Id == id, cancellationToken));

    public async Task<IReadOnlyList<AccessToken>> GetListAsync(CancellationToken cancellationToken) =>
        await dbContext.AccessTokens
            .AsNoTracking()
            .OrderBy(token => token.IssuedAt)
            .ToListAsync(cancellationToken);

    public async Task AddAsync(AccessToken token, CancellationToken cancellationToken)
    {
        dbContext.AccessTokens.Add(token);
        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task UpdateAsync(AccessToken token, CancellationToken cancellationToken)
    {
        if (dbContext.Entry(token).State == EntityState.Detached)
        {
            dbContext.AccessTokens.Update(token);
        }

        await dbContext.SaveChangesAsync(cancellationToken);
    }

    public async Task<Result<int, Error>> RemoveDeadAsync(DeadTokenRetention retention, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(retention);

        try
        {
            // The model decides for each token, from when it died, so the rule is in one place. What goes is
            // named by its identity, exactly as the store holds it.
            var ends = await dbContext.AskDirectlyAsync(
                ReadEnds,
                row => (Id: row.IsDBNull(0) ? null : row.GetString(0), ExpiresAt: row.ReadInstant(1), RevokedAt: row.ReadInstant(2)),
                cancellationToken);
            var dead = ends
                .Where(token => token.Id is not null && retention.Removes(AccessToken.DeadSince(token.ExpiresAt, token.RevokedAt, now), now))
                .Select(token => token.Id)
                .ToList();
            if (dead.Count == 0)
            {
                return 0;
            }

            // Decided. From here the step is finished whatever the caller does.
            var ids = new SqliteParameter("@ids", SqliteType.Text) { Value = JsonSerializer.Serialize(dead) };
            return await dbContext.ChangeDirectlyAsync(RemoveThese, CancellationToken.None, ids);
        }
        catch (SqliteException refused)
        {
            return refused.ToError("Dead access tokens were not removed");
        }
    }
}
