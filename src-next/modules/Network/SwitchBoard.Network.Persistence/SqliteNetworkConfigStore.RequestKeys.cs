using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Internal.Configuration;
using static SwitchBoard.Network.Persistence.StoredValue;

namespace SwitchBoard.Network.Persistence;

public sealed partial class SqliteNetworkConfigStore
{
    private const int RequestKeyPartMaxBytes = 128;

    private const string OperationQuery = """
        SELECT op.operation_id, op.candidate_revision_no, op.expected_active_revision_no, op.outcome,
               op.started_at_utc, op.completed_at_utc, op.detail,
               k.client_request_key, k.caller_identifier, k.request_payload_digest
        FROM cfg_apply_operations AS op
        LEFT JOIN cfg_operation_request_keys AS k ON k.operation_id = op.operation_id
        """;

    // SECURITY INVARIANT: A client request key identifies an operation only within its caller's scope.
    private const string RequestKeyFilter = " WHERE k.caller_identifier = ? AND k.client_request_key = ?";

    public ValueTask<Result<ConfigApplyOperationRecord?>> GetOperationAsync(Guid operationId,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
        {
            using var row = db.Prepare(OperationQuery +
                " WHERE op.operation_id = ? ORDER BY k.created_at_utc, k.caller_identifier, k.client_request_key LIMIT 1",
                operationId);
            return row.Read() ? ReadOperation(row) : null;
        });

    public ValueTask<Result<ConfigApplyOperationRecord?>> FindOperationByClientRequestKeyAsync(
        string callerIdentifier, string clientRequestKey, CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Read(location, cancellationToken, db =>
        {
            ValidateRequestKey(callerIdentifier, clientRequestKey);
            using var row = db.Prepare(OperationQuery + RequestKeyFilter, callerIdentifier, clientRequestKey);
            return row.Read() ? ReadOperation(row) : null;
        });

    private static ConfigApplyOperationRecord ReadOperation(SqliteStatement row)
    {
        var outcome = row.Text(3) switch
        {
            "Pending" => ConfigApplyOutcome.Pending,
            "Committed" => ConfigApplyOutcome.Committed,
            "Rejected" => ConfigApplyOutcome.Rejected,
            "RolledBack" => ConfigApplyOutcome.RolledBack,
            "RollbackFailed" => ConfigApplyOutcome.RollbackFailed,
            _ => throw new InvalidDataException()
        };
        var digest = row.OptionalText(9);
        return new(row.Id(0), row.Long(1), row.OptionalLong(2), outcome, row.Utc(4),
            row.IsNull(5) ? null : row.Utc(5), row.OptionalText(6), row.OptionalText(7), row.OptionalText(8),
            digest is null ? null : Require(ContentDigest.Create(digest)).Value);
    }

    public ValueTask<UnitResult> RecordClientRequestKeyAsync(Guid operationId, string callerIdentifier,
        string clientRequestKey, string requestPayloadDigestHex, DateTimeOffset createdAtUtc,
        CancellationToken cancellationToken = default) =>
        SqliteStoreConnection.Write(location, cancellationToken, db =>
        {
            ValidateRequestKey(callerIdentifier, clientRequestKey);
            _ = Require(ContentDigest.Create(requestPayloadDigestHex));
            var timestamp = Utc(createdAtUtc);
            using var existing = db.Prepare(
                "SELECT operation_id, request_payload_digest FROM cfg_operation_request_keys AS k" + RequestKeyFilter,
                callerIdentifier, clientRequestKey);
            if (existing.Read())
            {
                if (existing.Id(0) != operationId || existing.Text(1) != requestPayloadDigestHex)
                {
                    throw new StoreFailure(new ConflictError("Client request key was already used for a different request payload."));
                }
                return;
            }

            db.Execute("""
                INSERT INTO cfg_operation_request_keys
                    (caller_identifier, client_request_key, operation_id, request_payload_digest, created_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """, callerIdentifier, clientRequestKey, operationId, requestPayloadDigestHex, timestamp);
        });

    private static void ValidateRequestKey(string callerIdentifier, string clientRequestKey)
    {
        if (string.IsNullOrEmpty(callerIdentifier) || Utf8.GetByteCount(callerIdentifier) > RequestKeyPartMaxBytes
            || string.IsNullOrEmpty(clientRequestKey) || Utf8.GetByteCount(clientRequestKey) > RequestKeyPartMaxBytes)
        {
            throw new InvalidDataException();
        }
    }
}
