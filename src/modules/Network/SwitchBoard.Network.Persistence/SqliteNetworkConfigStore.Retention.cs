using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Internal.Configuration;

namespace SwitchBoard.Network.Persistence;

public sealed partial class SqliteNetworkConfigStore
{
    // Rank protected revisions ahead of ordinary history. NULL pointers must not poison membership tests.
    private const string Protected = """
        WITH protected(revision_no) AS (
            SELECT active_revision_no FROM cfg_revision_state WHERE active_revision_no IS NOT NULL
            UNION SELECT previous_good_revision_no FROM cfg_revision_state WHERE previous_good_revision_no IS NOT NULL
            UNION SELECT candidate_revision_no FROM cfg_apply_operations WHERE outcome = 'Pending'
        )
        """;

    private const string Evicted = Protected + """
        , evicted AS (
            SELECT revision_no FROM cfg_revisions
            WHERE materialized_on_root = 0 AND revision_no NOT IN protected
            ORDER BY revision_no DESC LIMIT -1 OFFSET max(0, ?1 - (
                SELECT count(*) FROM cfg_revisions WHERE materialized_on_root = 1 OR revision_no IN protected
            ))
        )
        """;

    public ValueTask<Result<int>> PruneUnreferencedHistoryAndSecretsAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            db.Execute(Protected + """
                 UPDATE cfg_revisions SET materialized_on_root = 0
                 WHERE revision_no NOT IN protected AND revision_no IN (
                     SELECT revision_no FROM cfg_revisions WHERE materialized_on_root = 1
                     ORDER BY (revision_no IN protected) DESC, revision_no DESC LIMIT -1 OFFSET ?
                 )
                """, RollbackLimit);

            db.Execute(Evicted + """
                 DELETE FROM cfg_apply_operations WHERE outcome <> 'Pending' AND candidate_revision_no IN evicted
                """, HistoryLimit);
            int removed = db.Execute(Evicted + " DELETE FROM cfg_revisions WHERE revision_no IN evicted", HistoryLimit);

            // SECURITY INVARIANT: INV-SECRETS-ISOLATED
            // A retained snapshot may be the only remaining reference. Abort the entire trim on malformed data.
            var referenced = new HashSet<Guid>();
            using var live = db.Prepare("""
                SELECT secret_id FROM cfg_exits WHERE secret_id IS NOT NULL
                UNION ALL SELECT secret_id FROM cfg_proxy_providers WHERE secret_id IS NOT NULL
                UNION ALL SELECT secret_id FROM cfg_rule_providers WHERE secret_id IS NOT NULL
                """);
            while (live.Read())
            {
                referenced.Add(live.Id(0));
            }
            using var retained = db.Prepare("SELECT canonical_snapshot_json FROM cfg_revisions");
            while (retained.Read())
            {
                referenced.UnionWith(CanonicalConfigJsonCodec.ExtractReferencedSecretIds(retained.Text(0)));
            }
            var ids = JsonSerializer.Serialize(referenced.Select(id => id.ToString("D")).ToArray(),
                CanonicalConfigJsonContext.Default.StringArray);
            return removed + db.Execute("""
                DELETE FROM cfg_secrets WHERE secret_id NOT IN (SELECT value FROM json_each(?))
                """, ids);
        });
}
