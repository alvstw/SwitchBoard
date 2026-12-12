using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Platform.Abstractions;

namespace SwitchBoard.Network.Persistence;

public sealed class SqliteMaterializedAssetRepository(IStorageLocation location) : IMaterializedAssetRepository
{
    private const int MaxAssets = 196;

    public ValueTask<Result<IReadOnlyList<MaterializedAssetDto>>> ListAllAsync(
        CancellationToken cancellationToken = default) => List(null, cancellationToken);

    public ValueTask<Result<IReadOnlyList<MaterializedAssetDto>>> ListByKindAsync(MaterializedAssetKind kind,
        CancellationToken cancellationToken = default) => List(kind, cancellationToken);

    private ValueTask<Result<IReadOnlyList<MaterializedAssetDto>>> List(MaterializedAssetKind? filter,
        CancellationToken cancellationToken) =>
        SqliteStoreConnection.Read<IReadOnlyList<MaterializedAssetDto>>(location, cancellationToken, db =>
        {
            using var rows = db.Prepare("""
                SELECT asset_kind, name, sha256, size_bytes, source_pinned_version, promoted_at_utc
                FROM network_materialized_assets WHERE ?1 IS NULL OR asset_kind = ?1 ORDER BY asset_kind, name
                """, filter is null ? null : Kind(filter.Value).Name);
            var assets = new List<MaterializedAssetDto>();
            while (rows.Read())
            {
                var kind = rows.Text(0) switch
                {
                    "geodata" => MaterializedAssetKind.Geodata,
                    "proxy_provider" => MaterializedAssetKind.ProxyProvider,
                    "rule_provider" => MaterializedAssetKind.RuleProvider,
                    _ => throw new InvalidDataException()
                };
                if (assets.Count == MaxAssets || rows.Long(3) < 0)
                {
                    throw new InvalidDataException();
                }
                assets.Add(new(kind, rows.Text(1), StoredValue.Require(ContentDigest.Create(rows.Text(2))).Value,
                    rows.Long(3), rows.OptionalText(4), rows.Utc(5)));
            }
            return assets;
        });

    public ValueTask<UnitResult> UpsertPromotedAsync(MaterializedAssetDto asset,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            var (kind, limit) = Kind(asset.AssetKind);
            _ = StoredValue.Require(ContentDigest.Create(asset.Sha256Hex));
            db.Execute("""
                INSERT INTO network_materialized_assets
                    (asset_kind, name, sha256, size_bytes, source_pinned_version, promoted_at_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(asset_kind, name) DO UPDATE SET sha256 = excluded.sha256, size_bytes = excluded.size_bytes,
                    source_pinned_version = excluded.source_pinned_version, promoted_at_utc = excluded.promoted_at_utc
                """, kind, asset.Name, asset.Sha256Hex, asset.SizeBytes, asset.SourcePinnedVersion, asset.PromotedAtUtc);
            using var counts = db.Prepare("""
                SELECT count(*), count(*) FILTER (WHERE asset_kind = ?) FROM network_materialized_assets
                """, kind);
            if (!counts.Read() || counts.Int(0) > MaxAssets || counts.Int(1) > limit)
            {
                throw new StoreFailure(new ConflictError("Materialized asset limit exceeded."));
            }
        });

    public ValueTask<UnitResult> DeleteAsync(MaterializedAssetKind kind, string name,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            db.Execute("DELETE FROM network_materialized_assets WHERE asset_kind = ? AND name = ?", Kind(kind).Name, name);
        });

    private static (string Name, int Limit) Kind(MaterializedAssetKind kind) => kind switch
    {
        MaterializedAssetKind.Geodata => ("geodata", 4),
        MaterializedAssetKind.ProxyProvider => ("proxy_provider", NetworkLimits.MaxProxyProviders),
        MaterializedAssetKind.RuleProvider => ("rule_provider", NetworkLimits.MaxRuleProviders),
        _ => throw new InvalidDataException()
    };
}
