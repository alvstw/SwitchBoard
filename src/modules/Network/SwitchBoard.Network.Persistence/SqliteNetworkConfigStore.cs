using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Platform.Abstractions;
using static SwitchBoard.Network.Persistence.StoredValue;

namespace SwitchBoard.Network.Persistence;

public sealed partial class SqliteNetworkConfigStore(IStorageLocation location, TimeProvider clock) : INetworkConfigStore
{
    private const int HistoryLimit = 50;
    private const int RollbackLimit = 20;

    public ValueTask<Result<NetworkConfiguration?>> LoadActiveAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
        {
            var active = LiveConfiguration.Load(db);
            if (active is not null)
            {
                VerifyReferences(db, active);
            }
            return active;
        });

    public ValueTask<Result<ConfigRevisionPointerState>> GetRevisionStateAsync(CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, State);

    private static ConfigRevisionPointerState State(SqliteStoreConnection db)
    {
        using var row = db.Prepare("""
            SELECT last_revision_no, active_revision_no, previous_good_revision_no FROM cfg_revision_state WHERE id = 1
            """);
        if (!row.Read())
        {
            throw new InvalidDataException();
        }
        return new(row.Long(0), row.OptionalLong(1), row.OptionalLong(2));
    }

    private const string RevisionQuery = """
        SELECT revision_no, canonical_snapshot_json, compiled_sha256, requires_restart, created_by, summary,
               created_at_utc, materialized_on_root FROM cfg_revisions
        """;

    public ValueTask<Result<StoredConfigRevision?>> GetRevisionAsync(long revisionNumber,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db => Revision(db, revisionNumber));

    private static StoredConfigRevision? Revision(SqliteStoreConnection db, long revisionNumber)
    {
        _ = Require(ConfigRevisionNumber.Create(revisionNumber));
        using var row = db.Prepare(RevisionQuery + " WHERE revision_no = ?", revisionNumber);
        return row.Read() ? ReadRevision(row) : null;
    }

    private static StoredConfigRevision ReadRevision(SqliteStatement row)
    {
        var json = row.Text(1);
        _ = Require(CanonicalConfigJsonCodec.DeserializeStored(json, requireCanonicalEncoding: true));
        return new(row.Long(0), json, Require(ContentDigest.Create(row.Text(2))).Value, row.Bool(3),
            row.Text(4), row.Text(5), row.Utc(6), row.Bool(7));
    }

    public ValueTask<Result<IReadOnlyList<StoredConfigRevision>>> ListRevisionsAsync(int limit = HistoryLimit,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyList<StoredConfigRevision>>(location, cancellationToken, db =>
        {
            using var rows = db.Prepare(RevisionQuery + " ORDER BY revision_no DESC LIMIT ?", Math.Clamp(limit, 0, HistoryLimit));
            var revisions = new List<StoredConfigRevision>();
            while (rows.Read())
            {
                revisions.Add(ReadRevision(rows));
            }
            return revisions;
        });

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Never load a secret by secret_id alone; require an exact (secret_id, owner_kind, owner_id) match.
    public ValueTask<Result<IReadOnlyDictionary<SecretReference, string>>> LoadSecretsForReferencesAsync(
        IReadOnlyCollection<SecretOwnerLookup> secretReferences, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyDictionary<SecretReference, string>>(location, cancellationToken, db =>
        {
            var secrets = new Dictionary<SecretReference, string>();
            var ownersBySecret = new Dictionary<SecretReference, (SecretOwnerKind Kind, Guid OwnerId)>();
            foreach (var lookup in secretReferences)
            {
                if (lookup is null)
                {
                    throw new StoreFailure(new InvalidValueError("Secret lookup entry must not be null."));
                }

                if (ownersBySecret.TryGetValue(lookup.SecretId, out var existingOwner))
                {
                    if (existingOwner != (lookup.OwnerKind, lookup.OwnerId))
                    {
                        throw new StoreFailure(new InvalidValueError("A secret version must have a single owner."));
                    }

                    continue;
                }

                ownersBySecret.Add(lookup.SecretId, (lookup.OwnerKind, lookup.OwnerId));
                using var row = db.Prepare("""
                    SELECT payload_json, created_at_utc FROM cfg_secrets
                    WHERE secret_id = ? AND owner_kind = ? AND owner_id = ?
                    """, lookup.SecretId.Value, Owner(lookup.OwnerKind), lookup.OwnerId);
                if (!row.Read())
                {
                    throw new StoreFailure(new NotFoundError("A referenced secret version was not found."));
                }

                _ = row.Utc(1);
                secrets.Add(lookup.SecretId, row.Text(0));
            }
            return secrets;
        });

    public ValueTask<Result<StagedCandidateResult>> StageCandidateAsync(Guid operationId,
        NetworkConfiguration configuration, string canonicalSnapshotJson, IReadOnlyList<StoredSecretVersion> newSecrets,
        ContentDigest compiledDigest, bool requiresRestart, string createdBy, string summary, DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db => Stage(db, operationId, configuration,
            canonicalSnapshotJson, newSecrets, compiledDigest, requiresRestart, createdBy, summary, nowUtc));

    private static StagedCandidateResult Stage(SqliteStoreConnection db, Guid operationId,
        NetworkConfiguration configuration, string canonicalSnapshotJson, IReadOnlyList<StoredSecretVersion> newSecrets,
        ContentDigest compiledDigest, bool requiresRestart, string createdBy, string summary, DateTimeOffset nowUtc,
        long? requestedRevision = null)
    {
        if (CanonicalConfigJsonCodec.Serialize(configuration) != canonicalSnapshotJson)
        {
            throw new InvalidDataException();
        }
        var validated = Require(CanonicalConfigJsonCodec.Deserialize(canonicalSnapshotJson, requireCanonicalEncoding: true));
        _ = LiveConfiguration.Sections(ConfigSnapshot.Capture(validated));
        var state = State(db);
        var next = checked(state.LastRevisionNumber + 1);
        if (requestedRevision is not null && requestedRevision != next)
        {
            throw new StoreFailure(new ConflictError("The requested revision is not the next revision."));
        }
        db.Execute("UPDATE cfg_revision_state SET last_revision_no = ? WHERE id = 1", next);
        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // A rotation is insert-only. Verify every retained reference against its exact owner before submission.
        using var insert = db.Prepare("""
            INSERT INTO cfg_secrets (secret_id, owner_kind, owner_id, payload_json, created_at_utc) VALUES (?, ?, ?, ?, ?)
            """);
        foreach (var secret in newSecrets)
        {
            insert.Execute(secret.SecretId.Value, Owner(secret.OwnerKind), secret.OwnerId, secret.PayloadJson,
                secret.CreatedAtUtc);
        }
        VerifyReferences(db, validated);
        db.Execute("""
            INSERT INTO cfg_revisions (revision_no, canonical_snapshot_json, compiled_sha256, requires_restart,
                created_by, summary, created_at_utc, materialized_on_root) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """, next, canonicalSnapshotJson, compiledDigest.Value, requiresRestart, createdBy, summary, nowUtc);
        InsertPendingOperation(db, operationId, next, state.ActiveRevisionNumber, nowUtc);
        return new(operationId, next, state.ActiveRevisionNumber);
    }

    public ValueTask<UnitResult> StageRollbackAsync(Guid operationId, long targetRevisionNumber,
        long? expectedActiveRevisionNumber, DateTimeOffset nowUtc, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            var active = State(db).ActiveRevisionNumber;
            if (expectedActiveRevisionNumber is not null && expectedActiveRevisionNumber != active)
            {
                throw new StoreFailure(new ConflictError("The active revision changed before rollback."));
            }
            using var target = db.Prepare("""
                SELECT materialized_on_root FROM cfg_revisions WHERE revision_no = ?
                """, targetRevisionNumber);
            if (!target.Read() || !target.Bool(0))
            {
                throw new StoreFailure(new NotFoundError("Rollback revision is not materialized on the supervisor."));
            }
            InsertPendingOperation(db, operationId, targetRevisionNumber, active, nowUtc);
        });

    private static void InsertPendingOperation(SqliteStoreConnection db, Guid operationId, long candidateRevision,
        long? expectedActiveRevision, DateTimeOffset nowUtc)
    {
        db.Execute("""
            INSERT INTO cfg_apply_operations (operation_id, candidate_revision_no, expected_active_revision_no,
                outcome, started_at_utc) VALUES (?, ?, ?, 'Pending', ?)
            """, operationId, candidateRevision, expectedActiveRevision, nowUtc);
    }

    private static void VerifyReferences(SqliteStoreConnection db, NetworkConfiguration configuration)
    {
        foreach (var reference in CanonicalConfigJsonCodec.EnumerateSecretReferences(configuration))
        {
            using var row = db.Prepare("""
                SELECT created_at_utc FROM cfg_secrets WHERE secret_id = ? AND owner_kind = ? AND owner_id = ?
                """, reference.SecretId.Value, Owner(reference.OwnerKind), reference.OwnerId);
            if (!row.Read())
            {
                throw new StoreFailure(new SecurityViolationError("A secret reference has no matching owner."));
            }
            _ = row.Utc(0);
        }
    }

    private static string Owner(SecretOwnerKind kind) => kind switch
    {
        SecretOwnerKind.Exit => "exit",
        SecretOwnerKind.ProxyProvider => "proxy_provider",
        SecretOwnerKind.RuleProvider => "rule_provider",
        _ => throw new InvalidDataException()
    };

    private const string PendingQuery = """
        SELECT operation_id, candidate_revision_no, expected_active_revision_no, started_at_utc, detail
        FROM cfg_apply_operations WHERE outcome = 'Pending'
        """;

    public ValueTask<Result<IReadOnlyList<ConfigApplyOperationRecord>>> ListPendingOperationsAsync(
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read<IReadOnlyList<ConfigApplyOperationRecord>>(location, cancellationToken, db =>
        {
            using var rows = db.Prepare(PendingQuery + " ORDER BY candidate_revision_no");
            var operations = new List<ConfigApplyOperationRecord>();
            while (rows.Read())
            {
                operations.Add(ReadPending(rows));
            }
            return operations;
        });

    private static ConfigApplyOperationRecord ReadPending(SqliteStatement row) =>
        new(row.Id(0), row.Long(1), row.OptionalLong(2), ConfigApplyOutcome.Pending, row.Utc(3), null, row.OptionalText(4));

    public ValueTask<UnitResult> CompleteApplyOperationAsync(Guid operationId, ConfigApplyOutcome outcome,
        NetworkConfiguration? promotedConfiguration, long? observedActiveRevisionNumber, DateTimeOffset completedAtUtc,
        string? detail = null, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            using var row = db.Prepare(PendingQuery + " AND operation_id = ?", operationId);
            if (!row.Read())
            {
                throw new StoreFailure(new ConflictError("The apply operation is not pending."));
            }
            var pending = ReadPending(row);
            if (outcome == ConfigApplyOutcome.Committed)
            {
                if (promotedConfiguration is null || (observedActiveRevisionNumber is not null
                    && observedActiveRevisionNumber != pending.CandidateRevisionNumber))
                {
                    throw new StoreFailure(new ConflictError("The observed revision does not match the candidate."));
                }
                Commit(db, pending, CanonicalConfigJsonCodec.Serialize(promotedConfiguration), completedAtUtc);
            }
            Finish(db, pending.OperationId, outcome, completedAtUtc, detail);
        });

    private static void Commit(SqliteStoreConnection db, ConfigApplyOperationRecord pending,
        string? expectedSnapshot, DateTimeOffset nowUtc)
    {
        var state = State(db);
        var candidate = pending.CandidateRevisionNumber;
        var reconciled = state.ActiveRevisionNumber == candidate;
        if (!reconciled && state.ActiveRevisionNumber != pending.ExpectedActiveRevisionNumber)
        {
            throw new StoreFailure(new ConflictError("The active revision changed after staging."));
        }
        Promote(db, candidate, expectedSnapshot, reconciled ? state.PreviousGoodRevisionNumber : state.ActiveRevisionNumber, nowUtc);
    }

    private static void Finish(SqliteStoreConnection db, Guid operationId, ConfigApplyOutcome outcome,
        DateTimeOffset completedAtUtc, string? detail)
    {
        if (outcome is not (ConfigApplyOutcome.Committed or ConfigApplyOutcome.Rejected
            or ConfigApplyOutcome.RolledBack or ConfigApplyOutcome.RollbackFailed))
        {
            throw new InvalidDataException();
        }
        if (db.Execute("""
            UPDATE cfg_apply_operations SET outcome = ?, completed_at_utc = ?, detail = ?
            WHERE operation_id = ? AND outcome = 'Pending'
            """, outcome.ToString(), completedAtUtc, detail, operationId) != 1)
        {
            throw new StoreFailure(new ConflictError("The apply operation is not pending."));
        }
    }

    public ValueTask<UnitResult> ReconcileActiveRevisionAsync(long authoritativeActiveRevisionNumber,
        NetworkConfiguration activeConfiguration, long? previousGoodRevisionNumber, DateTimeOffset nowUtc,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
            Promote(db, authoritativeActiveRevisionNumber, CanonicalConfigJsonCodec.Serialize(activeConfiguration), previousGoodRevisionNumber, nowUtc));

    private static void Promote(SqliteStoreConnection db, long revision, string? expectedSnapshot,
        long? previousGood, DateTimeOffset nowUtc)
    {
        using var row = db.Prepare("SELECT canonical_snapshot_json, created_at_utc FROM cfg_revisions WHERE revision_no = ?", revision);
        if (!row.Read())
        {
            throw new StoreFailure(new NotFoundError("Unknown network revision."));
        }
        _ = row.Utc(1);
        var snapshot = row.Text(0);
        if (expectedSnapshot is not null && expectedSnapshot != snapshot)
        {
            throw new StoreFailure(new ConflictError("The configuration differs from the staged revision."));
        }
        var validated = Require(CanonicalConfigJsonCodec.DeserializeStored(snapshot, requireCanonicalEncoding: true));
        LiveConfiguration.Replace(db, validated, nowUtc);
        db.Execute("UPDATE cfg_revisions SET materialized_on_root = 1 WHERE revision_no = ?", revision);
        if (db.Execute("""
            UPDATE cfg_revision_state SET previous_good_revision_no = ?, active_revision_no = ? WHERE id = 1
            """, previousGood, revision) != 1)
        {
            throw new InvalidDataException();
        }
    }

    public ValueTask<UnitResult> SaveStagedCandidateAsync(ConfigRevisionNumber revision,
        NetworkConfiguration configuration, ContentDigest payloadDigest, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            var utc = clock.GetUtcNow();
            Stage(db, EntityId.NewGuidV7(utc), configuration, CanonicalConfigJsonCodec.Serialize(configuration), [], payloadDigest,
                NetworkConfiguration.RequiresProcessRestart(LiveConfiguration.Load(db), configuration),
                "SwitchBoard", string.Empty, utc, revision.Value);
        });

    public ValueTask<UnitResult> PromoteCommittedRevisionAsync(ConfigRevisionNumber revision,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            using var row = db.Prepare(PendingQuery + " AND candidate_revision_no = ?", revision.Value);
            if (!row.Read())
            {
                throw new StoreFailure(new ConflictError("No pending operation for the revision."));
            }
            var pending = ReadPending(row);
            var utc = clock.GetUtcNow();
            Commit(db, pending, expectedSnapshot: null, utc);
            Finish(db, pending.OperationId, ConfigApplyOutcome.Committed, utc, null);
        });
}
