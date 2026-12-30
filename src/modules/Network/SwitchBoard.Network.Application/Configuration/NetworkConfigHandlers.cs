using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Abstractions;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Application.Routing;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Internal.Configuration;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Network.Application.Configuration;

public sealed partial class NetworkConfigHandlers(
    INetworkConfigStore store,
    IEngineConfigCompiler compiler,
    IMaterializedAssetRepository assets,
    IRootSupervisorGateway supervisor,
    NetworkMonitorHost monitor,
    IEventStreamHub events,
    TimeProvider clock,
    string materializedProviderRootPath,
    IEngineConfigImporter? importer = null,
    ISystemAuditRecorder? audit = null) : IAsyncDisposable
{
    private static readonly TimeSpan BackgroundSettleTimeout = TimeSpan.FromSeconds(45);
    private static readonly TimeSpan BackgroundSettlePollInterval = TimeSpan.FromMilliseconds(500);
    private readonly Lock _backgroundLock = new();
    private readonly CancellationTokenSource _shutdown = new();
    private Task _activeOperation = Task.CompletedTask;
    private Task? _drainTask;
    private Guid? _finalizingOperationId;
    private bool _shuttingDown;

    public ValueTask DrainAsync()
    {
        Task drain;
        lock (_backgroundLock)
        {
            _drainTask ??= DrainCoreAsync();
            drain = _drainTask;
        }

        return new ValueTask(drain);
    }

    private async Task DrainCoreAsync()
    {
        Task active;
        lock (_backgroundLock)
        {
            _shuttingDown = true;
            active = _activeOperation;
        }

        await _shutdown.CancelAsync();
        try
        {
            await active;
        }
        catch (OperationCanceledException)
        {
            // Pending operations remain durable and reconcile on the next startup.
        }
        finally
        {
            _shutdown.Dispose();
        }
    }

    public ValueTask DisposeAsync() => DrainAsync();

    private bool IsShuttingDown()
    {
        lock (_backgroundLock)
        {
            return _shuttingDown;
        }
    }

    private bool IsFinalizing(Guid operationId)
    {
        lock (_backgroundLock)
        {
            return _finalizingOperationId == operationId;
        }
    }

    private sealed class TerminalEventSlot
    {
        public (long Revision, ConfigApplyOutcome Outcome)? Value { get; set; }
    }

    private bool TryStartBackgroundOperation(
        Guid operationId,
        NetworkMonitorHost.PlannedOperationLease lease,
        Func<CancellationToken, Task<(long Revision, ConfigApplyOutcome Outcome)?>> work)
    {
        lock (_backgroundLock)
        {
            if (_shuttingDown)
            {
                return false;
            }

            _finalizingOperationId = operationId;
            var token = _shutdown.Token;
            _activeOperation = RunBackgroundAsync(operationId, lease, work, token);
            return true;
        }
    }

    private async Task RunBackgroundAsync(
        Guid operationId,
        NetworkMonitorHost.PlannedOperationLease lease,
        Func<CancellationToken, Task<(long Revision, ConfigApplyOutcome Outcome)?>> work,
        CancellationToken shutdownToken)
    {
        (long Revision, ConfigApplyOutcome Outcome)? terminalEvent = null;
        await Task.Yield();
        try
        {
            terminalEvent = await work(shutdownToken);
        }
        catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
        {
            // Leave the pending operation durable for startup reconciliation (INV-CONFIG-DURABLE-RECONCILE).
        }
        catch (Exception)
        {
            events.Publish(new("runtime.alert", AccessPermission.Administer, clock.GetUtcNow(),
                "Background configuration operation failed unexpectedly."));
        }
        finally
        {
            // Release the planned operation lock (and record its FSM transition) before publishing or exposing the terminal outcome.
            try
            {
                await lease.DisposeAsync();
            }
            finally
            {
                if (terminalEvent is { } settled)
                {
                    Publish(settled.Revision, settled.Outcome);
                }

                lock (_backgroundLock)
                {
                    if (_finalizingOperationId == operationId)
                    {
                        _finalizingOperationId = null;
                    }
                }
            }
        }
    }
    public async ValueTask<Result<NetworkConfigSummaryDto>> GetConfigAsync(
        GetNetworkConfigQuery query, CancellationToken cancellationToken = default)
    {
        var state = await store.GetRevisionStateAsync(cancellationToken);
        if (state.IsFailure) return state.Error;
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        var current = await store.GetRevisionStateAsync(cancellationToken);
        if (current.IsFailure) return current.Error;
        if (state.Value != current.Value) return new ConflictError("Revision changed during the configuration read.");
        var config = active.Value;
        string? snapshot = null;
        if (config is not null && query.CallerPermission == AccessPermission.Administer)
        {
            var export = CanonicalConfigJsonCodec.Export(config);
            if (export.IsFailure) return export.Error;
            snapshot = export.Value;
        }

        var summaryWarnings = config is { Basic: { Mode: RoutingMode.Global, GlobalTarget: null } }
            ? config.Warnings.Append("Active legacy Global configuration has no configured Global target. Configure a Global target and apply.").ToArray()
            : config?.Warnings ?? [];

        return new NetworkConfigSummaryDto(state.Value.ActiveRevisionNumber, state.Value.PreviousGoodRevisionNumber,
            config?.Traffic.Mode, config?.Traffic.GuardMode, config?.Traffic.GuardFaultPolicy,
            (int?)config?.Traffic.GuardFaultReleaseTimeout.TotalSeconds, config?.Traffic.BlockIpv6WhenEngineIpv6Disabled,
            config?.Basic.ProxyPort.Value, config?.Basic.Mode, config?.Tunnel.Stack, config?.Dns.ResolutionMode,
            config?.Exits.Count ?? 0, config?.ProxyProviders.Count ?? 0, config?.ProxyGroups.Count ?? 0,
            config?.RuleProviders.Count ?? 0, config?.Rules.Count ?? 0, summaryWarnings, snapshot,
            config?.Basic.GlobalTarget?.Value);
    }

    public async ValueTask<Result<IReadOnlyList<ConfigRevisionSummaryDto>>> ListRevisionsAsync(
        ListConfigRevisionsQuery query, CancellationToken cancellationToken = default)
    {
        if (query.Limit is < 1 or > 50) return new InvalidValueError("Revision limit must be 1..50.");
        var state = await store.GetRevisionStateAsync(cancellationToken);
        if (state.IsFailure) return state.Error;
        var history = await store.ListRevisionsAsync(query.Limit, cancellationToken);
        if (history.IsFailure) return history.Error;
        return history.Value.Select(r => new ConfigRevisionSummaryDto(r.RevisionNumber, r.CompiledSha256Hex,
            r.RequiresRestart, r.CreatedBy, r.Summary, r.CreatedAtUtc, r.MaterializedOnRoot,
            r.RevisionNumber == state.Value.ActiveRevisionNumber,
            r.RevisionNumber == state.Value.PreviousGoodRevisionNumber)).ToArray();
    }

    public async ValueTask<Result<string>> ExportRedactedAsync(
        ExportRedactedConfigQuery query, CancellationToken cancellationToken = default)
    {
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        return active.Value is null
            ? new NotFoundError("No active configuration.")
            : CanonicalConfigJsonCodec.Export(active.Value);
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Imported secrets are counted and discarded here; only the secret-free canonical preview is returned.
    public ValueTask<Result<ConfigImportPreviewDto>> ImportConfigAsync(
        ImportNetworkConfigCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (importer is null)
            return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(
                new UnavailableError("Configuration importer is not configured."));

        if (string.IsNullOrWhiteSpace(command.RawEngineConfigPayload) ||
            Encoding.UTF8.GetByteCount(command.RawEngineConfigPayload) > NetworkLimits.MaxCompiledConfigBytes)
        {
            return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(new ConfigImportPreviewDto(
                Valid: false,
                CanonicalSnapshotJson: null,
                ExtractedSecretCount: 0,
                StrippedManagedKeys: [],
                Warnings: [],
                Errors: ["Legacy configuration payload must be non-empty and within the 4 MiB limit."]));
        }

        var imported = importer.Import(command.RawEngineConfigPayload, clock);
        if (imported.IsFailure)
        {
            if (imported.Error.Code is ErrorCode.Unavailable or ErrorCode.Timeout or ErrorCode.Internal)
                return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(imported.Error);

            return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(new ConfigImportPreviewDto(
                Valid: false,
                CanonicalSnapshotJson: null,
                ExtractedSecretCount: 0,
                StrippedManagedKeys: [],
                Warnings: [],
                Errors: [imported.Error.Message]));
        }

        var value = imported.Value;
        var warnings = value.Configuration.Warnings
            .Concat(value.Warnings)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var exported = CanonicalConfigJsonCodec.Export(value.Configuration);
        if (exported.IsFailure)
        {
            return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(new ConfigImportPreviewDto(
                Valid: false,
                CanonicalSnapshotJson: null,
                ExtractedSecretCount: value.ExtractedSecrets.Count,
                StrippedManagedKeys: value.StrippedManagedKeys,
                Warnings: warnings,
                Errors: [exported.Error.Message]));
        }

        return ValueTask.FromResult<Result<ConfigImportPreviewDto>>(new ConfigImportPreviewDto(
            Valid: true,
            CanonicalSnapshotJson: exported.Value,
            ExtractedSecretCount: value.ExtractedSecrets.Count,
            StrippedManagedKeys: value.StrippedManagedKeys,
            Warnings: warnings,
            Errors: []));
    }

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Imports legacy configuration and hands extracted secrets directly to staged apply without returning them.
    public async ValueTask<Result<ConfigApplyResultDto>> ImportAndApplyConfigAsync(
        ImportAndApplyNetworkConfigCommand command, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (importer is null)
            return new UnavailableError("Configuration importer is not configured.");

        if (string.IsNullOrWhiteSpace(command.RawEngineConfigPayload) ||
            Encoding.UTF8.GetByteCount(command.RawEngineConfigPayload) > NetworkLimits.MaxCompiledConfigBytes)
            return new InvalidValueError("Legacy configuration payload must be non-empty and within the 4 MiB limit.");

        var imported = importer.Import(command.RawEngineConfigPayload, clock);
        if (imported.IsFailure) return imported.Error;

        var exported = CanonicalConfigJsonCodec.Export(imported.Value.Configuration);
        if (exported.IsFailure) return exported.Error;

        var secrets = imported.Value.ExtractedSecrets.ToDictionary(
            static pair => pair.Key.Value,
            static pair => pair.Value);
        var apply = new ApplyNetworkConfigCommand(
            exported.Value,
            command.Summary,
            command.Context,
            secrets,
            command.ExpectedActiveRevision,
            command.ClientRequestKey);
        return await ApplyConfigAsync(apply, cancellationToken);
    }

    public async ValueTask<Result<ConfigValidationResultDto>> ValidateConfigAsync(
        ValidateNetworkConfigCommand command, CancellationToken cancellationToken = default)
    {
        if (command.SecretChanges is not null && command.NewSecretPayloads is { Count: > 0 })
            return new ConfigValidationResultDto(false, false, null, [], ["Use only one secret input format."]);
        var validChanges = SecretChanges.Validate(command.SecretChanges ?? []);
        if (validChanges.IsFailure)
            return new ConfigValidationResultDto(false, false, null, [], [validChanges.Error.Message]);
        var active = await store.LoadActiveAsync(cancellationToken);
        if (active.IsFailure) return active.Error;
        var changes = command.SecretChanges is null ? null : new SecretChanges(active.Value, command.SecretChanges, clock);
        var parsed = CanonicalConfigJsonCodec.Deserialize(command.CanonicalSnapshotJson, changes is null ? null : changes.Bind);
        if (parsed.IsFailure) return new ConfigValidationResultDto(false, false, null, [], [parsed.Error.Message]);
        var config = parsed.Value;
        var prepared = await PrepareAsync(config, changes?.Payloads ?? command.NewSecretPayloads, active.Value, cancellationToken);
        if (prepared.IsFailure)
        {
            if (prepared.Error.Code is ErrorCode.Unavailable or ErrorCode.Timeout or ErrorCode.Internal)
                return prepared.Error;
            return new ConfigValidationResultDto(false, false, null, config.Warnings, [prepared.Error.Message]);
        }

        var transportSize = supervisor.ValidateRevisionTransportSize(prepared.Value.Snapshot, prepared.Value.ExitSecrets);
        if (transportSize.IsFailure)
            return new ConfigValidationResultDto(false, false, null, config.Warnings, [transportSize.Error.Message]);

        return new ConfigValidationResultDto(true, prepared.Value.Compiled.RequiresProcessRestart,
            prepared.Value.Digest.Value, config.Warnings, []);
    }

    private sealed record Candidate(CompiledEngineConfig Compiled, ContentDigest Digest,
        IReadOnlyList<StoredSecretVersion> NewSecrets, string Snapshot,
        IReadOnlyDictionary<Guid, string> ExitSecrets);

    private async ValueTask<Result<Candidate>> PrepareAsync(NetworkConfiguration config,
        IReadOnlyDictionary<Guid, string>? supplied, NetworkConfiguration? active, CancellationToken ct)
    {
        var snapshot = CanonicalConfigJsonCodec.Export(config);
        if (snapshot.IsFailure) return snapshot.Error;

        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // Resolve only referenced versions. Rotation is insert-only, bound to one owner at staging.
        var seen = new HashSet<SecretReference>();
        var existing = new List<SecretOwnerLookup>();
        var versions = new List<StoredSecretVersion>();
        var resolved = new Dictionary<SecretReference, string>();
        foreach (var reference in CanonicalConfigJsonCodec.EnumerateSecretReferences(config))
        {
            var secret = reference.SecretId;
            if (!seen.Add(secret)) return new InvalidValueError("A secret version must have a single owner.");
            if (supplied is not null && supplied.TryGetValue(secret.Value, out var payload))
            {
                if (string.IsNullOrEmpty(payload) || Encoding.UTF8.GetByteCount(payload) > 16_384)
                    return new InvalidValueError("Invalid secret payload size.");
                if (reference.OwnerKind == SecretOwnerKind.Exit)
                {
                    var candidateExit = config.Exits.FirstOrDefault(e => e.Id == reference.OwnerId);
                    if (candidateExit is null)
                        return new InvalidValueError("Secret owner is absent from the candidate.");
                    var decoded = ExitSecretEnvelopeCodec.Decode(candidateExit.Protocol, payload);
                    if (decoded.IsFailure) return decoded.Error;
                }
                versions.Add(new(secret, reference.OwnerKind, reference.OwnerId, payload, clock.GetUtcNow()));
                resolved.Add(secret, payload);
            }
            else
            {
                // SECURITY INVARIANT: INV-SECRETS-ISOLATED (ADR-017 3A)
                // Never allow retaining or reusing an exit's write-only secret unless it matches the currently active
                // exit's exact secret version and endpoint/protocol/TLS binding (blocks historical removed-exit reuse).
                if (reference.OwnerKind == SecretOwnerKind.Exit)
                {
                    var priorExit = active?.Exits.FirstOrDefault(e => e.Id == reference.OwnerId);
                    var candidateExit = config.Exits.FirstOrDefault(e => e.Id == reference.OwnerId);
                    if (priorExit is null
                        || priorExit.SecretRef is null
                        || priorExit.SecretRef != reference.SecretId
                        || candidateExit is null
                        || !priorExit.HasSameCredentialBinding(candidateExit))
                    {
                        return new SecurityViolationError(
                            "Retaining an exit secret requires matching the active exit's current secret version, server, port, protocol, and transport security.");
                    }
                }

                existing.Add(reference);
            }
        }

        if (versions.Count != (supplied?.Count ?? 0))
            return new InvalidValueError("A supplied secret is not referenced by the candidate.");
        if (existing.Count != 0)
        {
            var stored = await store.LoadSecretsForReferencesAsync(existing, ct);
            if (stored.IsFailure) return stored.Error;
            foreach (var lookup in existing)
            {
                if (!stored.Value.TryGetValue(lookup.SecretId, out var payload) || string.IsNullOrEmpty(payload))
                    return new NotFoundError("A referenced secret version is missing.");
                resolved.Add(lookup.SecretId, payload);
            }
        }

        var compiled = compiler.Compile(config, resolved, active, materializedProviderRootPath);
        if (compiled.IsFailure) return compiled.Error;
        var digest = ContentDigest.Create(compiled.Value.PayloadSha256Hex);
        if (digest.IsFailure) return digest.Error;
        var required = config.RequiredGeodataKinds.Union(compiled.Value.RequiredGeodataKinds).ToHashSet();
        if (required.Count != 0)
        {
            var installed = await assets.ListByKindAsync(MaterializedAssetKind.Geodata, ct);
            if (installed.IsFailure) return installed.Error;
            required.RemoveWhere(kind => installed.Value.Any(asset =>
                asset.AssetKind == MaterializedAssetKind.Geodata && asset.Name == kind.ToString() && asset.SizeBytes > 0));
            if (required.Count != 0) return new GeodataRequiredError(required);
        }

        var exitSecrets = new Dictionary<Guid, string>();
        foreach (var exit in config.Exits)
        {
            if (exit.SecretRef is { } secretRef && resolved.TryGetValue(secretRef, out var payload))
            {
                exitSecrets[secretRef.Value] = payload;
            }
        }

        return new Candidate(compiled.Value, digest.Value, versions, snapshot.Value, exitSecrets);
    }

    public ValueTask<Result<ConfigApplyResultDto>> ApplyConfigAsync(
        ApplyNetworkConfigCommand command, CancellationToken cancellationToken = default) =>
        ApplyCoreAsync(command, waitForCompletion: true, cancellationToken);

    public ValueTask<Result<ConfigApplyResultDto>> BeginApplyConfigAsync(
        BeginApplyNetworkConfigCommand command, CancellationToken cancellationToken = default) =>
        ApplyCoreAsync(new ApplyNetworkConfigCommand(
            command.CanonicalSnapshotJson,
            command.Summary,
            command.Context,
            command.NewSecretPayloads,
            command.ExpectedActiveRevision,
            command.ClientRequestKey,
            command.SecretChanges), waitForCompletion: false, cancellationToken);

    private async ValueTask<Result<ConfigApplyResultDto>> ApplyCoreAsync(
        ApplyNetworkConfigCommand command, bool waitForCompletion, CancellationToken ct)
    {
        if (command.Summary is null || command.Summary.Any(char.IsControl) || Encoding.UTF8.GetByteCount(command.Summary) > 256)
            return new InvalidValueError("Invalid revision summary.");
        if (string.IsNullOrEmpty(command.CanonicalSnapshotJson)
            || Encoding.UTF8.GetByteCount(command.CanonicalSnapshotJson) > NetworkLimits.MaxCompiledConfigBytes)
            return new InvalidValueError("Invalid configuration size.");
        if (command.SecretChanges is not null && command.NewSecretPayloads is { Count: > 0 })
            return new InvalidValueError("Use only one secret input format.");
        if (command.NewSecretPayloads is { } supplied && (supplied.Count >
            NetworkLimits.MaxExits + NetworkLimits.MaxProxyProviders + NetworkLimits.MaxRuleProviders
            || supplied.Values.Any(p => string.IsNullOrEmpty(p) || Encoding.UTF8.GetByteCount(p) > 16_384)))
            return new InvalidValueError("Invalid secret input.");
        var valid = SecretChanges.Validate(command.SecretChanges ?? []);
        if (valid.IsFailure) return valid.Error;
        var actor = command.Context.Actor.Identifier;
        string? digest = null;
        if (command.ClientRequestKey is { } key)
        {
            digest = ApplyDigest(command);
            var existing = await ReplayAsync(actor, key, digest, ct);
            if (existing.IsFailure) return existing.Error;
            if (existing.Value is { } prior) return prior;
        }
        if (!waitForCompletion && IsShuttingDown())
            return new UnavailableError("Service is shutting down.");

        var begun = await monitor.BeginPlannedAsync(configuration: true, failImmediatelyIfBusy: !waitForCompletion, ct);
        if (begun.IsFailure)
        {
            if (!waitForCompletion && begun.Error is ConflictError && command.ClientRequestKey is { } retryKey)
            {
                var raced = await ReplayAsync(actor, retryKey, digest!, ct);
                if (raced.IsFailure) return raced.Error;
                if (raced.Value is { } prior) return prior;
            }
            return begun.Error;
        }

        var lease = begun.Value;
        var leaseTransferred = false;
        try
        {
            if (command.ClientRequestKey is { } lockedKey)
            {
                var existing = await ReplayAsync(actor, lockedKey, digest!, ct);
                if (existing.IsFailure) return existing.Error;
                if (existing.Value is { } prior) return prior;
            }

            var state = await store.GetRevisionStateAsync(ct);
            if (state.IsFailure) return state.Error;
            if (command.ExpectedActiveRevision is { } expectedRevision && expectedRevision != (state.Value.ActiveRevisionNumber ?? 0))
                return RevisionConflict(state.Value.ActiveRevisionNumber);
            var active = await store.LoadActiveAsync(ct);
            if (active.IsFailure) return active.Error;
            var changes = command.SecretChanges is null ? null : new SecretChanges(active.Value, command.SecretChanges, clock);
            var parsed = CanonicalConfigJsonCodec.Deserialize(command.CanonicalSnapshotJson, changes is null ? null : changes.Bind);
            if (parsed.IsFailure) return parsed.Error;
            var config = parsed.Value;
            var prepared = await PrepareAsync(config, changes?.Payloads ?? command.NewSecretPayloads, active.Value, ct);
            if (prepared.IsFailure) return prepared.Error;
            var candidate = prepared.Value;
            var compiled = candidate.Compiled;
            var transportSize = supervisor.ValidateRevisionTransportSize(candidate.Snapshot, candidate.ExitSecrets);
            if (transportSize.IsFailure) return transportSize.Error;
            var operationId = EntityId.NewGuidV7(clock);

            // SECURITY INVARIANT: INV-CONFIG-DURABLE-RECONCILE
            // Only the store allocates revision numbers. A lost reply leaves durable intent for reconciliation.
            var staged = await store.StageCandidateAsync(operationId, config, candidate.Snapshot, candidate.NewSecrets,
                candidate.Digest, compiled.RequiresProcessRestart, command.Context.Actor.Identifier, command.Summary,
                clock.GetUtcNow(), ct);
            if (staged.IsFailure) return staged.Error;
            var binding = await BindRequestAsync(operationId, actor, command.ClientRequestKey, digest,
                staged.Value.ExpectedActiveRevisionNumber, state.Value.ActiveRevisionNumber ?? 0);
            if (binding.IsFailure) return binding.Error;
            var revision = staged.Value.CandidateRevisionNumber;
            var expected = staged.Value.ExpectedActiveRevisionNumber ?? 0;

            if (!waitForCompletion)
            {
                if (!TryStartBackgroundOperation(operationId, lease, token => CompleteBackgroundApplyAsync(
                        operationId, revision, expected, candidate, config, active.Value, token)))
                {
                    _ = await store.CompleteApplyOperationAsync(operationId, ConfigApplyOutcome.Rejected, null,
                        state.Value.ActiveRevisionNumber, clock.GetUtcNow(), cancellationToken: CancellationToken.None);
                    _ = await store.PruneUnreferencedHistoryAndSecretsAsync(CancellationToken.None);
                    return new UnavailableError("Service is shutting down.");
                }

                leaseTransferred = true;
                return new ConfigApplyResultDto(operationId, revision, state.Value.ActiveRevisionNumber ?? 0,
                    ConfigApplyOutcome.Pending, compiled.RequiresProcessRestart, null, config.Warnings);
            }

            return await ExecuteStagedApplyAsync(operationId, revision, expected, candidate, config, active.Value,
                recordCompletionAudit: false, terminal: null, ct);
        }
        finally
        {
            if (!leaseTransferred)
            {
                await lease.DisposeAsync();
            }
        }
    }

    private async Task<(long Revision, ConfigApplyOutcome Outcome)?> CompleteBackgroundApplyAsync(
        Guid operationId, long revision, long expected, Candidate candidate, NetworkConfiguration config,
        NetworkConfiguration? previousActive, CancellationToken ct)
    {
        var terminal = new TerminalEventSlot();
        var result = await ExecuteStagedApplyAsync(operationId, revision, expected, candidate, config, previousActive,
            recordCompletionAudit: true, terminal, ct);
        if (result.IsFailure && terminal.Value is null)
        {
            events.Publish(new("runtime.alert", AccessPermission.Administer, clock.GetUtcNow(),
                $"Background configuration operation did not settle ({result.Error.Code})."));
        }

        return terminal.Value;
    }

    private async ValueTask<Result<ConfigApplyResultDto>> ExecuteStagedApplyAsync(
        Guid operationId, long revision, long expected, Candidate candidate, NetworkConfiguration config,
        NetworkConfiguration? previousActive, bool recordCompletionAudit, TerminalEventSlot? terminal, CancellationToken ct)
    {
        var compiled = candidate.Compiled;
        var reply = await supervisor.SubmitRevisionAsync(revision, expected, candidate.Digest.Value,
            candidate.Snapshot, candidate.ExitSecrets, ct);
        var observation = reply.IsSuccess ? reply : await supervisor.GetStatusAsync(ct);
        if (observation.IsFailure) return reply.Error;
        var status = observation.Value;
        var outcome = Observe(status, revision);
        if (outcome == ConfigApplyOutcome.Pending && recordCompletionAudit
            && (status.InFlightRevision == revision || status.LastOutcomeName == "Pending"))
        {
            (status, outcome) = await WaitForSupervisorSettlementAsync(revision, status, ct);
        }
        if (outcome == ConfigApplyOutcome.Pending)
        {
            if (reply.IsFailure)
            {
                // An explicit non-transient refusal while Root confirms no in-flight revision for this candidate
                // proves Root rejected the submission before staging; retire the local pending operation cleanly.
                if (IsDefinitivePreStageRefusal(reply.Error)
                    && status.InFlightRevision is null
                    && status.LastOutcomeName != "Pending"
                    && status.ActiveRevision != revision
                    && status.LastOutcomeCandidateRevision != revision)
                {
                    var retired = await store.CompleteApplyOperationAsync(operationId, ConfigApplyOutcome.Rejected, null,
                        Positive(status.ActiveRevision), clock.GetUtcNow(), cancellationToken: CancellationToken.None);
                    _ = await store.PruneUnreferencedHistoryAndSecretsAsync(CancellationToken.None);
                    if (retired.IsSuccess && recordCompletionAudit)
                    {
                        if (terminal is not null) terminal.Value = (revision, ConfigApplyOutcome.Rejected);
                        else Publish(revision, ConfigApplyOutcome.Rejected);
                        await RecordOperationCompletionAuditAsync(ControlActionKind.ConfigurationApplied, "network-config",
                            succeeded: false, FormattableString.Invariant($"outcome=Rejected, rev {revision} (active {status.ActiveRevision})"));
                    }
                }

                return reply.Error;
            }
            return new ConfigApplyResultDto(operationId, revision, status.ActiveRevision, outcome,
                compiled.RequiresProcessRestart, "Awaiting supervisor confirmation.", config.Warnings);
        }

        // A client disconnect cannot undo an observed outcome. Finish the local transaction independently.
        ct = CancellationToken.None;
        var committed = outcome == ConfigApplyOutcome.Committed;
        var detail = outcome == ConfigApplyOutcome.RollbackFailed
            ? "Rollback failed. Verify the active configuration before repair." : null;
        var complete = await store.CompleteApplyOperationAsync(operationId, outcome, committed ? config : null,
            Positive(status.ActiveRevision), clock.GetUtcNow(), detail: detail, cancellationToken: ct);
        if (complete.IsFailure) return complete.Error;
        var warnings = new List<string>(config.Warnings);
        var pruned = await store.PruneUnreferencedHistoryAndSecretsAsync(ct);
        if (pruned.IsFailure) warnings.Add("Revision history maintenance failed.");
        if (committed)
            await SyncGlobalTargetIfNeededAsync(config, status, previousActive, forceSync: false, warnings, "Applied", ct);
        if (terminal is not null) terminal.Value = (revision, outcome);
        else Publish(revision, outcome);
        if (recordCompletionAudit)
        {
            await RecordOperationCompletionAuditAsync(ControlActionKind.ConfigurationApplied, "network-config",
                succeeded: committed,
                FormattableString.Invariant($"outcome={outcome}, rev {revision} (active {status.ActiveRevision})"));
        }
        return new ConfigApplyResultDto(operationId, revision, status.ActiveRevision, outcome,
            compiled.RequiresProcessRestart, detail, warnings);
    }

    private async ValueTask<(SupervisorStatusSnapshot Status, ConfigApplyOutcome Outcome)> WaitForSupervisorSettlementAsync(
        long revision, SupervisorStatusSnapshot current, CancellationToken ct)
    {
        var started = clock.GetTimestamp();
        var status = current;
        var outcome = Observe(status, revision);
        while (outcome == ConfigApplyOutcome.Pending
            && (status.InFlightRevision == revision || status.LastOutcomeName == "Pending")
            && clock.GetElapsedTime(started) < BackgroundSettleTimeout)
        {
            await Task.Delay(BackgroundSettlePollInterval, clock, ct);
            var poll = await supervisor.GetStatusAsync(ct);
            if (poll.IsFailure) continue;
            status = poll.Value;
            outcome = Observe(status, revision);
        }

        return (status, outcome);
    }

    private async ValueTask<SupervisorStatusSnapshot> WaitForRollbackSettlementAsync(
        long target, SupervisorStatusSnapshot current, CancellationToken ct)
    {
        var started = clock.GetTimestamp();
        var status = current;
        while (!IsRollbackSettled(status, target)
            && (status.InFlightRevision == target || status.RevisionPhase == ConfigRevisionPhase.RollingBack
                || status.LastOutcomeName == "Pending")
            && clock.GetElapsedTime(started) < BackgroundSettleTimeout)
        {
            await Task.Delay(BackgroundSettlePollInterval, clock, ct);
            var poll = await supervisor.GetStatusAsync(ct);
            if (poll.IsFailure) continue;
            status = poll.Value;
        }

        return status;
    }

    private static bool IsRollbackSettled(SupervisorStatusSnapshot status, long target) =>
        status.RevisionPhase == ConfigRevisionPhase.RollbackFailed
        || IsRollbackSucceeded(status, target);

    private static bool IsRollbackSucceeded(SupervisorStatusSnapshot status, long target) =>
        status.ActiveRevision == target
        && status.InFlightRevision is null
        && status.RevisionPhase is ConfigRevisionPhase.RolledBack or ConfigRevisionPhase.Committed;

    private async ValueTask RecordOperationCompletionAuditAsync(
        ControlActionKind actionKind, string target, bool succeeded, string detail)
    {
        if (audit is null) return;
        var recorded = await audit.RecordSystemEventAsync(actionKind, target, succeeded, detail, CancellationToken.None);
        if (recorded.IsFailure)
        {
            events.Publish(new("network.audit.degraded", AccessPermission.Administer,
                clock.GetUtcNow(), "Configuration completion audit append failed."));
        }
        else if (!recorded.Value)
        {
            events.Publish(new("network.audit.degraded", AccessPermission.Administer,
                clock.GetUtcNow(), "Configuration completion audit anchor lagged."));
        }
    }

    private static long? Positive(long value) => value > 0 ? value : null;

    private static bool IsDefinitivePreStageRefusal(Error error) =>
        error is InvalidValueError or ValidationFailedError or SecurityViolationError
            or ConflictError or ForbiddenError or ProtocolViolationError;

    private static long? Previous(SupervisorStatusSnapshot status) =>
        status.PreviousGoodRevision == status.ActiveRevision ? null : Positive(status.PreviousGoodRevision);

    private static ConfigApplyOutcome Observe(SupervisorStatusSnapshot status, long revision)
    {
        if (status.InFlightRevision is not null || status.LastOutcomeName == "Pending"
            || status.RevisionPhase is not (ConfigRevisionPhase.Idle or ConfigRevisionPhase.Committed
                or ConfigRevisionPhase.RolledBack or ConfigRevisionPhase.RollbackFailed))
            return ConfigApplyOutcome.Pending;

        if (status.LastOutcomeCandidateRevision == revision)
        {
            switch (status.LastOutcomeName)
            {
                case "Rejected":
                case "Interrupted":
                    return ConfigApplyOutcome.Rejected;
                case "RolledBack": return ConfigApplyOutcome.RolledBack;
                case "RollbackFailed": return ConfigApplyOutcome.RollbackFailed;
                case "Committed": break;
                default: return ConfigApplyOutcome.Pending;
            }
        }

        return status.ActiveRevision == revision && status.RevisionPhase != ConfigRevisionPhase.RollbackFailed
            ? ConfigApplyOutcome.Committed : ConfigApplyOutcome.Pending;
    }

    public ValueTask<Result<ConfigApplyResultDto>> RollbackConfigAsync(
        RollbackNetworkConfigCommand command, CancellationToken cancellationToken = default) =>
        RollbackCoreAsync(command, waitForCompletion: true, cancellationToken);

    public ValueTask<Result<ConfigApplyResultDto>> BeginRollbackConfigAsync(
        BeginRollbackNetworkConfigCommand command, CancellationToken cancellationToken = default) =>
        RollbackCoreAsync(new RollbackNetworkConfigCommand(
            command.TargetRevision,
            command.Context,
            command.ExpectedActiveRevision,
            command.ClientRequestKey), waitForCompletion: false, cancellationToken);

    private async ValueTask<Result<ConfigApplyResultDto>> RollbackCoreAsync(
        RollbackNetworkConfigCommand command, bool waitForCompletion, CancellationToken ct)
    {
        var actor = command.Context.Actor.Identifier;
        string? digest = null;
        if (command.ClientRequestKey is { } key)
        {
            digest = Sha256(FormattableString.Invariant($"rollback|{command.TargetRevision}|{command.ExpectedActiveRevision}"));
            var existing = await ReplayAsync(actor, key, digest, ct);
            if (existing.IsFailure) return existing.Error;
            if (existing.Value is { } prior) return prior;
        }
        if (!waitForCompletion && IsShuttingDown())
            return new UnavailableError("Service is shutting down.");

        var begun = await monitor.BeginPlannedAsync(configuration: true, failImmediatelyIfBusy: !waitForCompletion, ct);
        if (begun.IsFailure)
        {
            if (!waitForCompletion && begun.Error is ConflictError && command.ClientRequestKey is { } retryKey)
            {
                var raced = await ReplayAsync(actor, retryKey, digest!, ct);
                if (raced.IsFailure) return raced.Error;
                if (raced.Value is { } prior) return prior;
            }
            return begun.Error;
        }

        var lease = begun.Value;
        var leaseTransferred = false;
        try
        {
            if (command.ClientRequestKey is { } lockedKey)
            {
                var existing = await ReplayAsync(actor, lockedKey, digest!, ct);
                if (existing.IsFailure) return existing.Error;
                if (existing.Value is { } prior) return prior;
            }

            var state = await store.GetRevisionStateAsync(ct);
            if (state.IsFailure) return state.Error;
            if (command.ExpectedActiveRevision is { } expected && expected != (state.Value.ActiveRevisionNumber ?? 0))
                return RevisionConflict(state.Value.ActiveRevisionNumber);
            var target = command.TargetRevision ?? state.Value.PreviousGoodRevisionNumber;
            if (target is not > 0 || target == state.Value.ActiveRevisionNumber)
                return new ConflictError("No distinct rollback target.");
            var revision = await store.GetRevisionAsync(target.Value, ct);
            if (revision.IsFailure) return revision.Error;
            if (revision.Value is not { MaterializedOnRoot: true } row || row.RevisionNumber != target)
                return new NotFoundError("Rollback revision is not materialized on the supervisor.");
            var config = CanonicalConfigJsonCodec.DeserializeStored(row.CanonicalSnapshotJson);
            if (config.IsFailure) return config.Error;
            var operation = EntityId.NewGuidV7(clock);
            var staged = await store.StageRollbackAsync(operation, target.Value, state.Value.ActiveRevisionNumber,
                clock.GetUtcNow(), ct);
            if (staged.IsFailure) return staged.Error;
            var binding = await BindRequestAsync(operation, actor, command.ClientRequestKey, digest,
                state.Value.ActiveRevisionNumber, command.ExpectedActiveRevision);
            if (binding.IsFailure) return binding.Error;

            if (!waitForCompletion)
            {
                if (!TryStartBackgroundOperation(operation, lease, token => CompleteBackgroundRollbackAsync(
                        operation, target.Value, config.Value, token)))
                {
                    _ = await store.CompleteApplyOperationAsync(operation, ConfigApplyOutcome.Rejected, null,
                        state.Value.ActiveRevisionNumber, clock.GetUtcNow(), cancellationToken: CancellationToken.None);
                    return new UnavailableError("Service is shutting down.");
                }

                leaseTransferred = true;
                return new ConfigApplyResultDto(operation, target.Value, state.Value.ActiveRevisionNumber ?? 0,
                    ConfigApplyOutcome.Pending, true, null, []);
            }

            return await ExecuteStagedRollbackAsync(operation, target.Value, config.Value,
                recordCompletionAudit: false, terminal: null, ct);
        }
        finally
        {
            if (!leaseTransferred)
            {
                await lease.DisposeAsync();
            }
        }
    }

    private async Task<(long Revision, ConfigApplyOutcome Outcome)?> CompleteBackgroundRollbackAsync(
        Guid operation, long target, NetworkConfiguration config, CancellationToken ct)
    {
        var terminal = new TerminalEventSlot();
        var result = await ExecuteStagedRollbackAsync(operation, target, config,
            recordCompletionAudit: true, terminal, ct);
        if (result.IsFailure && terminal.Value is null)
        {
            events.Publish(new("runtime.alert", AccessPermission.Administer, clock.GetUtcNow(),
                $"Background configuration operation did not settle ({result.Error.Code})."));
        }

        return terminal.Value;
    }

    private async ValueTask<Result<ConfigApplyResultDto>> ExecuteStagedRollbackAsync(
        Guid operation, long target, NetworkConfiguration config, bool recordCompletionAudit,
        TerminalEventSlot? terminal, CancellationToken ct)
    {
        var reply = await supervisor.RollbackRevisionAsync(target, ct);
        var observation = reply.IsSuccess ? reply : await supervisor.GetStatusAsync(ct);
        if (observation.IsFailure) return reply.Error;
        var status = observation.Value;
        if (recordCompletionAudit
            && !IsRollbackSettled(status, target)
            && (status.InFlightRevision == target || status.RevisionPhase == ConfigRevisionPhase.RollingBack
                || status.LastOutcomeName == "Pending"))
        {
            status = await WaitForRollbackSettlementAsync(target, status, ct);
        }
        if (!IsRollbackSucceeded(status, target))
        {
            if (reply.IsFailure && status.RevisionPhase != ConfigRevisionPhase.RollbackFailed)
            {
                if (recordCompletionAudit
                    && IsDefinitivePreStageRefusal(reply.Error)
                    && status.InFlightRevision is null
                    && status.LastOutcomeName != "Pending"
                    && status.LastOutcomeCandidateRevision != target)
                {
                    var retired = await store.CompleteApplyOperationAsync(operation, ConfigApplyOutcome.Rejected, null,
                        Positive(status.ActiveRevision), clock.GetUtcNow(), cancellationToken: CancellationToken.None);
                    if (retired.IsSuccess)
                    {
                        if (terminal is not null) terminal.Value = (target, ConfigApplyOutcome.Rejected);
                        else Publish(target, ConfigApplyOutcome.Rejected);
                        await RecordOperationCompletionAuditAsync(ControlActionKind.ConfigurationRolledBack,
                            $"network-config:rev-{target}", succeeded: false,
                            FormattableString.Invariant($"target rev {target}, outcome=Rejected (active {status.ActiveRevision})"));
                    }
                }

                return reply.Error;
            }
            var outcome = status.RevisionPhase == ConfigRevisionPhase.RollbackFailed
                ? ConfigApplyOutcome.RollbackFailed : ConfigApplyOutcome.Pending;
            if (outcome == ConfigApplyOutcome.RollbackFailed)
            {
                const string detail = "Rollback failed. Verify the active configuration before repair.";
                var failed = await store.CompleteApplyOperationAsync(operation, outcome, null,
                    Positive(status.ActiveRevision), clock.GetUtcNow(), detail: detail, cancellationToken: CancellationToken.None);
                if (failed.IsFailure) return failed.Error;
                if (terminal is not null) terminal.Value = (target, outcome);
                else Publish(target, outcome);
                if (recordCompletionAudit)
                {
                    await RecordOperationCompletionAuditAsync(ControlActionKind.ConfigurationRolledBack,
                        $"network-config:rev-{target}", succeeded: false,
                        FormattableString.Invariant($"target rev {target}, outcome=RollbackFailed (active {status.ActiveRevision})"));
                }
            }
            return new ConfigApplyResultDto(operation, target, status.ActiveRevision, outcome, true, null, []);
        }
        ct = CancellationToken.None;
        var result = await store.ReconcileActiveRevisionAsync(target, config, Previous(status), clock.GetUtcNow(), ct);
        if (result.IsFailure) return result.Error;
        var complete = await store.CompleteApplyOperationAsync(operation, ConfigApplyOutcome.RolledBack, null,
            target, clock.GetUtcNow(), cancellationToken: ct);
        if (complete.IsFailure) return complete.Error;
        var warnings = new List<string>(config.Warnings);
        await SyncGlobalTargetIfNeededAsync(config, status, null, forceSync: true, warnings, "Rolled back", ct);
        if (terminal is not null) terminal.Value = (target, ConfigApplyOutcome.RolledBack);
        else Publish(target, ConfigApplyOutcome.RolledBack);
        if (recordCompletionAudit)
        {
            await RecordOperationCompletionAuditAsync(ControlActionKind.ConfigurationRolledBack,
                $"network-config:rev-{target}", succeeded: true,
                FormattableString.Invariant($"target rev {target}, outcome=RolledBack (active {target})"));
        }
        return new ConfigApplyResultDto(operation, target, target, ConfigApplyOutcome.RolledBack, true, null, warnings);
    }

    public async ValueTask<UnitResult> ReconcileStartupAsync(
        ReconcileNetworkStartupCommand command, CancellationToken cancellationToken = default)
    {
        var result = await monitor.PlannedAsync(true, ReconcileAsync, cancellationToken);
        return result.IsFailure ? result.Error : UnitResult.Success();
    }

    private async ValueTask<Result<bool>> ReconcileAsync(CancellationToken ct)
    {
        var observation = await supervisor.GetStatusAsync(ct);
        if (observation.IsFailure) return observation.Error;
        var status = observation.Value;
        var pending = await store.ListPendingOperationsAsync(ct);
        if (pending.IsFailure) return pending.Error;

        // SECURITY INVARIANT: INV-CONFIG-DURABLE-RECONCILE
        // Never infer refusal from silence or promote a candidate just because it was staged.
        foreach (var operation in pending.Value)
        {
            var revision = operation.CandidateRevisionNumber;
            var outcome = Observe(status, revision);
            if (outcome == ConfigApplyOutcome.Pending) continue;
            NetworkConfiguration? promoted = null;
            if (outcome == ConfigApplyOutcome.Committed)
            {
                var retained = await store.GetRevisionAsync(revision, ct);
                if (retained.IsFailure) return retained.Error;
                if (retained.Value is not { } row || row.RevisionNumber != revision)
                    return new NotFoundError("Pending revision is absent from local history.");
                // A pending apply creates an unmaterialized candidate. A rollback targets an
                // already materialized revision and must not be committed as a new candidate.
                if (row.MaterializedOnRoot)
                {
                    outcome = ConfigApplyOutcome.RolledBack;
                }
                else
                {
                    var snapshot = CanonicalConfigJsonCodec.DeserializeStored(row.CanonicalSnapshotJson);
                    if (snapshot.IsFailure) return snapshot.Error;
                    promoted = snapshot.Value;
                }
            }

            var complete = await store.CompleteApplyOperationAsync(operation.OperationId, outcome, promoted,
                Positive(status.ActiveRevision), clock.GetUtcNow(), cancellationToken: ct);
            if (complete.IsFailure) return complete.Error;
            if (promoted is not null && status.ActiveRevision == revision)
                await SyncGlobalTargetIfNeededAsync(promoted, status, null, forceSync: true, warnings: null, "Reconciled", ct);
            Publish(revision, outcome);
        }

        if (status.InFlightRevision is not null || status.RevisionPhase == ConfigRevisionPhase.RollbackFailed)
            return new ConflictError("Supervisor revision is not settled.");
        var state = await store.GetRevisionStateAsync(ct);
        if (state.IsFailure) return state.Error;
        if (state.Value.ActiveRevisionNumber != Positive(status.ActiveRevision)
            || state.Value.PreviousGoodRevisionNumber != Previous(status))
        {
            if (status.ActiveRevision <= 0 || status.RevisionPhase is not (ConfigRevisionPhase.Committed
                or ConfigRevisionPhase.RolledBack or ConfigRevisionPhase.Idle) || status.LastOutcomeName == "Pending")
                return new ConflictError("Supervisor active revision cannot be confirmed.");
            var active = await ReadRevisionAsync(status.ActiveRevision, ct);
            if (active.IsFailure) return active.Error;
            var pointerChanged = state.Value.ActiveRevisionNumber != Positive(status.ActiveRevision);
            var reconciled = await store.ReconcileActiveRevisionAsync(status.ActiveRevision, active.Value,
                Previous(status), clock.GetUtcNow(), ct);
            if (reconciled.IsFailure) return reconciled.Error;
            if (pointerChanged)
                await SyncGlobalTargetIfNeededAsync(active.Value, status, null, forceSync: true, warnings: null, "Reconciled", ct);
        }

        var prune = await store.PruneUnreferencedHistoryAndSecretsAsync(ct);
        return prune.IsFailure ? prune.Error : true;
    }

    private async ValueTask SyncGlobalTargetIfNeededAsync(
        NetworkConfiguration promoted,
        SupervisorStatusSnapshot status,
        NetworkConfiguration? previous,
        bool forceSync,
        List<string>? warnings,
        string actionVerb,
        CancellationToken ct)
    {
        if (status.EnginePhase != EnginePhase.Running
            || promoted.Basic.Mode != RoutingMode.Global
            || promoted.Basic.GlobalTarget is not { } nextGlobal
            || (!forceSync && previous?.Basic.Mode == RoutingMode.Global && previous.Basic.GlobalTarget == nextGlobal))
        {
            return;
        }

        var sync = await supervisor.SelectProxyAsync(RoutingGraph.GlobalSelectorName, nextGlobal.Value, ct);
        if (sync.IsSuccess)
        {
            var read = await supervisor.ListProxyGroupsDetailedAsync(ct);
            if (read.IsSuccess
                && read.Value.Selected.TryGetValue(RoutingGraph.GlobalSelectorName, out var observed)
                && string.Equals(observed, nextGlobal.Value, StringComparison.Ordinal))
            {
                events.Publish(new("network.routing.changed", AccessPermission.Observe, clock.GetUtcNow(), "Global routing target updated."));
                return;
            }
        }

        warnings?.Add($"{actionVerb} configuration, but could not confirm live Global routing target '{nextGlobal.Value}'; verify selection on Engine.");
    }

    private async ValueTask<Result<NetworkConfiguration>> ReadRevisionAsync(long revision, CancellationToken ct)
    {
        var stored = await store.GetRevisionAsync(revision, ct);
        if (stored.IsFailure) return stored.Error;
        return stored.Value is { } row && row.RevisionNumber == revision
            ? CanonicalConfigJsonCodec.DeserializeStored(row.CanonicalSnapshotJson)
            : new NotFoundError("Supervisor revision is absent from local history.");
    }

    private void Publish(long revision, ConfigApplyOutcome outcome) =>
        events.Publish(new("network.config", AccessPermission.Observe, clock.GetUtcNow(), $"Revision {revision} {outcome}."));
}
