using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Internal.Access;

namespace SwitchBoard.Platform.Persistence;

public sealed class SqliteAccessTokenRepository(IStorageLocation location, TimeProvider clock) : IAccessTokenRepository
{
    private const string SelectTokens = """
        SELECT id, label, token_hash, permission, created_at_utc, expires_at_utc, revoked_at_utc FROM access_tokens
        """;

    public ValueTask<Result<AccessToken?>> FindByHashAsync(AccessTokenHash tokenHash, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
            Find(db, SelectTokens + " WHERE token_hash = ?1;", tokenHash.Value));

    public ValueTask<Result<AccessToken?>> FindByIdAsync(AccessTokenId id, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
            Find(db, SelectTokens + " WHERE id = ?1;", id.ToString()));

    public ValueTask<Result<IReadOnlyList<AccessToken>>> ListAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyList<AccessToken>>(location, cancellationToken, db =>
        {
            using var rows = db.Prepare(SelectTokens + " ORDER BY created_at_utc, id;");
            var tokens = new List<AccessToken>();
            while (rows.Read())
            {
                tokens.Add(Rehydrate(rows));
            }

            return tokens;
        });

    public ValueTask<Result<int>> CountActiveAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db => CountActive(db, atUtc));

    public ValueTask<UnitResult> SaveAsync(AccessToken token, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            var now = SqliteStatement.RequireUtc(clock.GetUtcNow());
            var id = token.Id.ToString();
            if (token.Id.Value == Guid.Empty)
            {
                throw new InvalidDataException();
            }

            // The only change after issuance is revocation. A stale save cannot
            // replace the hash, raise the permission or undo a committed revocation.
            var existing = Find(db, SelectTokens + " WHERE id = ?1;", id);
            if (existing is null && token.IsActiveAt(now) && CountActive(db, now) >= AccessLimits.MaxActiveTokens)
            {
                throw new StoreException(new BusinessRuleError("The active access token limit has been reached."));
            }

            using var save = db.Prepare("""
                INSERT INTO access_tokens (id, label, token_hash, permission, created_at_utc, expires_at_utc, revoked_at_utc)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(id) DO UPDATE SET revoked_at_utc = excluded.revoked_at_utc
                WHERE label = excluded.label AND token_hash = excluded.token_hash AND permission = excluded.permission
                  AND created_at_utc = excluded.created_at_utc AND expires_at_utc IS excluded.expires_at_utc
                  AND (revoked_at_utc IS NULL OR revoked_at_utc = excluded.revoked_at_utc);
                """);
            save.Bind(1, id);
            save.Bind(2, token.Label.Value);
            save.Bind(3, token.TokenHash.Value);
            save.Bind(4, (int)token.Permission);
            save.BindUtc(5, token.CreatedAtUtc);
            save.BindUtc(6, token.ExpiresAtUtc);
            save.BindUtc(7, token.RevokedAtUtc);
            save.Execute();
            if (db.Changes != 1)
            {
                throw new StoreException(new ConflictError("The access token has changed since issuance."));
            }
        });

    public ValueTask<Result<int>> TrimExpiredAndRevokedAsync(DateTimeOffset cutoffUtc, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.WriteCount(location, cancellationToken, db =>
        {
            // Even a cutoff in the future must not delete a still-active token.
            using var trim = db.Prepare("""
                DELETE FROM access_tokens
                WHERE revoked_at_utc < ?1 OR (expires_at_utc < ?1 AND expires_at_utc <= ?2);
                """);
            trim.BindUtc(1, cutoffUtc);
            trim.BindUtc(2, clock.GetUtcNow());
            trim.Execute();
            return db.Changes;
        });

    private static int CountActive(SqliteStoreConnection db, DateTimeOffset atUtc)
    {
        using var count = db.Prepare("""
            SELECT count(*) FROM access_tokens
            WHERE revoked_at_utc IS NULL AND (expires_at_utc IS NULL OR expires_at_utc > ?1);
            """);
        count.BindUtc(1, atUtc);
        count.RequireRow();
        return checked((int)count.Integer(0));
    }

    private static AccessToken? Find(SqliteStoreConnection db, string sql, string value)
    {
        using var row = db.Prepare(sql);
        row.Bind(1, value);
        return row.Read() ? Rehydrate(row) : null;
    }

    private static AccessToken Rehydrate(SqliteStatement row)
    {
        var permission = (AccessPermission)checked((int)row.Integer(3));
        if (!Enum.IsDefined(permission))
        {
            throw new InvalidDataException();
        }

        return AccessToken.Rehydrate(
            SqliteStatement.Stored(AccessTokenId.Create(row.Id(0))),
            SqliteStatement.Stored(AccessTokenLabel.Create(row.Text(1))),
            SqliteStatement.Stored(AccessTokenHash.Create(row.Text(2))),
            permission, row.Utc(4), row.OptionalUtc(5), row.OptionalUtc(6));
    }
}
