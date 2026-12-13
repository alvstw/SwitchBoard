using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Internal.Engine;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;

namespace SwitchBoard.Network.MacOS;

/// <summary>One bounded request per daemon socket connection. A lost reply never replays an operation.</summary>
public sealed class RootDaemonIpcClient(string socketPath, TimeProvider? clock = null) : IRootSupervisorGateway, IAuditAnchorPort
{
    private const IpcSocketKind Channel = IpcSocketKind.RootDaemon;
    private static readonly RootClientJsonContext Json = RootClientJsonContext.Default;
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public async ValueTask<Result<SupervisorStatusSnapshot>> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var result = await QueryAsync(RootGetStatus, Json.RootStatusResponse, cancellationToken);
        if (!result.TryGetValue(out var status))
        {
            return result.Error;
        }

        var outcome = status.LastOutcome;
        if (!Enum.IsDefined(status.EnginePhase) || !Enum.IsDefined(status.RevisionPhase) ||
            !Enum.IsDefined(status.GuardPhase) || !Enum.IsDefined(status.FaultKind) ||
            !ValidAuditTip(status.AuditTip) || !ValidBaseline(status.BaselineDigest) ||
            outcome is not null && (outcome.SchemaVersion != 1 || outcome.UpdatedAtUtc.Offset != TimeSpan.Zero ||
                outcome.LastOutcome is not ("Pending" or "Committed" or "Rejected" or "RolledBack" or "RollbackFailed" or "Interrupted")))
        {
            return InvalidReply();
        }

        // Only pending outcomes carry an in-flight candidate. A commit identifies it by the active revision.
        var candidate = outcome?.LastOutcome == "Committed" ? outcome.ActiveRevision : outcome?.InFlightRevision;
        return new SupervisorStatusSnapshot(status.EnginePhase, status.RevisionPhase, status.GuardPhase,
            status.ActiveRevision, status.PreviousGoodRevision, status.Pid, status.DroppedPacketCount,
            status.EngineGeneration, status.OperationId, status.GuardOperationId, status.AuditTip?.Sequence,
            status.AuditTip?.TipSha256Hex, status.BaselineDigest?.DigestSha256Hex, status.FaultKind,
            status.InFlightRevision, candidate, outcome?.LastOutcome, LastOutcomeDetail: null);
    }

    public ValueTask<UnitResult> StartEngineAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(EngineStart, cancellationToken);

    public ValueTask<UnitResult> StopEngineAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(EngineStop, cancellationToken);

    public ValueTask<UnitResult> ReloadEngineAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(EngineReload, cancellationToken);

    public ValueTask<UnitResult> RestartEngineAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(EngineRestart, cancellationToken);

    public UnitResult ValidateRevisionTransportSize(string canonicalSnapshotJson,
        IReadOnlyDictionary<Guid, string>? resolvedSecrets)
    {
        var payload = SerializeRevisionRequest(long.MaxValue, long.MaxValue, new string('0', NetworkLimits.DigestHexLength),
            canonicalSnapshotJson, resolvedSecrets);
        if (payload.IsFailure)
        {
            return payload.Error;
        }

        var probe = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, ConfigSubmitRevision,
            new string('0', 32), payload.Value);
        var encoded = IpcFraming.EncodeRequest(probe, Channel);
        if (encoded.IsFailure)
        {
            return new InvalidValueError("Revision exceeds the IPC limit.");
        }

        CryptographicOperations.ZeroMemory(encoded.Value);
        return UnitResult.Success();
    }

    public ValueTask<Result<SupervisorStatusSnapshot>> SubmitRevisionAsync(long revision, long expectedActiveRevision,
        string contentDigestHex, string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets,
        CancellationToken cancellationToken = default)
    {
        var payload = SerializeRevisionRequest(revision, expectedActiveRevision, contentDigestHex,
            canonicalSnapshotJson, resolvedSecrets);
        if (payload.IsFailure)
        {
            return ValueTask.FromResult<Result<SupervisorStatusSnapshot>>(payload.Error);
        }

        return ChangeRevisionAsync(ConfigSubmitRevision, payload.Value, cancellationToken);
    }

    private static Result<string> SerializeRevisionRequest(long revision, long expectedActiveRevision,
        string contentDigestHex, string canonicalSnapshotJson, IReadOnlyDictionary<Guid, string>? resolvedSecrets)
    {
        if (canonicalSnapshotJson.Length > IpcSocketPolicy.MaxFrameBytes(Channel))
        {
            return new InvalidValueError("Revision exceeds the IPC limit.");
        }

        var request = new ConfigSubmitRevisionRequest(revision, expectedActiveRevision, contentDigestHex,
            canonicalSnapshotJson, resolvedSecrets is { Count: > 0 } ? resolvedSecrets : null);
        var serialized = JsonSerializer.Serialize(request, Json.ConfigSubmitRevisionRequest);
        if (serialized.Length > IpcSocketPolicy.MaxFrameBytes(Channel))
        {
            return new InvalidValueError("Revision exceeds the IPC limit.");
        }

        return serialized;
    }

    public ValueTask<Result<SupervisorStatusSnapshot>> RollbackRevisionAsync(long? targetRevision,
        CancellationToken cancellationToken = default) =>
        ChangeRevisionAsync(ConfigRollback, JsonSerializer.Serialize(new(targetRevision), Json.ConfigRollbackRequest), cancellationToken);

    private async ValueTask<Result<SupervisorStatusSnapshot>> ChangeRevisionAsync(IpcCommandKind command, string payload,
        CancellationToken cancellationToken)
    {
        // Root acknowledges a revision with no payload. Observe current status on a fresh connection.
        var result = await ExecuteAsync(command, cancellationToken, payload);
        return result.IsFailure ? result.Error : await GetStatusAsync(cancellationToken);
    }

    public async ValueTask<Result<IReadOnlyList<SupervisorGeodataEntry>>> GetGeodataStatusAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await QueryAsync(GeodataGetStatus, Json.GeodataStatusResponse, cancellationToken);
        if (!result.TryGetValue(out var response))
        {
            return result.Error;
        }

        return response.Entries.Any(entry => entry is null || !Enum.IsDefined(entry.Kind) ||
            entry.SizeBytes < 0 || !IsDigest(entry.Sha256Hex))
            ? InvalidReply()
            : Result.Success(response.Entries);
    }

    public ValueTask<UnitResult> InstallStagedGeodataAsync(GeodataKind kind, string stagedSourcePath,
        string expectedSha256Hex, CancellationToken cancellationToken = default) =>
        ExecuteAsync(GeodataInstallStaged, cancellationToken, JsonSerializer.Serialize(
            new(kind, stagedSourcePath, expectedSha256Hex), Json.GeodataInstallStagedRequest));

    public ValueTask<UnitResult> InstallStagedProviderAsync(MaterializedAssetKind kind, string fileName,
        string stagedSourcePath, string expectedSha256Hex, CancellationToken cancellationToken = default)
    {
        var provider = kind switch
        {
            MaterializedAssetKind.ProxyProvider => "proxy",
            MaterializedAssetKind.RuleProvider => "rule",
            _ => null,
        };
        return provider is null
            ? ValueTask.FromResult<UnitResult>(new InvalidValueError("Expected a proxy or rule provider."))
            : ExecuteAsync(ProviderInstallStaged, cancellationToken, JsonSerializer.Serialize(
                new(provider, fileName, stagedSourcePath, expectedSha256Hex), Json.ProviderInstallStagedRequest));
    }

    public ValueTask<UnitResult> SetGuardConfigAsync(GuardMode mode, GuardFaultPolicy faultPolicy,
        int faultReleaseTimeoutSeconds, bool blockIpv6, string? dnsTargetIpv4, CancellationToken cancellationToken = default) =>
        ExecuteAsync(GuardSetConfig, cancellationToken, JsonSerializer.Serialize(
            new(mode, faultPolicy, faultReleaseTimeoutSeconds, blockIpv6, dnsTargetIpv4), Json.GuardSetConfigRequest));

    public ValueTask<UnitResult> ActivateGuardTunnelAsync(bool blockIpv6, string? sessionDnsTarget,
        CancellationToken cancellationToken = default) =>
        SetGuardConfigAsync(GuardMode.GuardTunnel, GuardFaultPolicy.HoldUntilUnseal, 30, blockIpv6, sessionDnsTarget, cancellationToken);

    public ValueTask<UnitResult> UnsealIdempotentlyAsync(CancellationToken cancellationToken = default) =>
        ExecuteAsync(GuardUnseal, cancellationToken);

    public ValueTask<UnitResult> ApplySystemProxyAsync(int? httpPort, int? socksPort, IReadOnlyList<string> bypassHosts,
        CancellationToken cancellationToken = default)
    {
        if (bypassHosts.Count > NetworkLimits.MaxBypassHosts ||
            bypassHosts.Any(host => string.IsNullOrWhiteSpace(host) || host.Length > NetworkLimits.MaxHostLength))
        {
            return ValueTask.FromResult<UnitResult>(new InvalidValueError("Invalid system proxy bypass list."));
        }

        // The port supplies no generation. Root journals this marker with the settings for this application.
        var generation = RandomNumberGenerator.GetInt32(1, int.MaxValue);
        return ExecuteAsync(SystemProxyApply, cancellationToken, JsonSerializer.Serialize(
            new(httpPort, socksPort, bypassHosts, generation), Json.SystemProxyApplyRequest));
    }

    public async ValueTask<Result<SupervisorSystemProxyRestoreResult>> RestoreSystemProxyDetailedAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await QueryAsync(SystemProxyRestore, Json.SystemProxyRestoreResponse, cancellationToken);
        return result.Map(report => new SupervisorSystemProxyRestoreResult(report.RestoredCount,
            report.PreservedAdminEdits.Count, report.UnresolvedServices.Count));
    }

    public async ValueTask<UnitResult> RestoreSystemProxyAsync(CancellationToken cancellationToken = default)
    {
        var result = await RestoreSystemProxyDetailedAsync(cancellationToken);
        if (result.IsFailure)
        {
            return result.Error;
        }

        return result.Value.UnresolvedServiceCount == 0
            ? UnitResult.Success()
            : new UnavailableError("Some system proxy settings could not be restored.");
    }

    public async ValueTask<Result<string>> GetVersionAsync(CancellationToken cancellationToken = default) =>
        (await QueryAsync(EngineControllerGetVersion, Json.EngineControllerVersionResponse, cancellationToken))
            .Map(response => response.Version);

    public async ValueTask<Result<IReadOnlyDictionary<string, IReadOnlyList<string>>>> ListProxyGroupsAsync(
        CancellationToken cancellationToken = default)
    {
        var detailed = await ListProxyGroupsDetailedAsync(cancellationToken);
        return detailed.Map(static snapshot => snapshot.Groups);
    }

    public async ValueTask<Result<LiveProxyGroupsSnapshot>> ListProxyGroupsDetailedAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await QueryAsync(EngineControllerListProxies, Json.EngineControllerProxiesResponse, cancellationToken);
        if (result.IsFailure)
        {
            return result.Error;
        }

        var response = result.Value;
        if (response.Groups is null || !response.Groups.Values.All(group => group is not null && group.All(name => name is not null)))
        {
            return InvalidReply();
        }

        var selected = new Dictionary<string, string>(StringComparer.Ordinal);
        if (response.Selected is not null)
        {
            foreach (var (groupName, current) in response.Selected)
            {
                if (!string.IsNullOrEmpty(groupName) && !string.IsNullOrEmpty(current))
                {
                    selected[groupName] = current;
                }
            }
        }

        return new LiveProxyGroupsSnapshot(response.Groups, selected);
    }

    public ValueTask<UnitResult> SelectProxyAsync(string groupName, string proxyName,
        CancellationToken cancellationToken = default) =>
        ExecuteAsync(EngineControllerSelectProxy, cancellationToken, JsonSerializer.Serialize(
            new(groupName, proxyName), Json.EngineControllerSelectProxyRequest));

    public async ValueTask<Result<int>> TestSingleExitDelayAsync(string exitName, string testUrl, TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (timeout.TotalMilliseconds is < 500 or > 10000)
        {
            return new InvalidValueError("Expected a delay timeout of 500..10000 ms.");
        }

        var request = new EngineControllerTestDelayRequest(exitName, testUrl, (int)timeout.TotalMilliseconds);
        var result = await QueryAsync(EngineControllerTestDelay, Json.EngineControllerDelayResponse, cancellationToken,
            JsonSerializer.Serialize(request, Json.EngineControllerTestDelayRequest));
        return result.Map(response => response.DelayMilliseconds);
    }

    public ValueTask<Result<(long Sequence, string DigestHex)?>> ReadTipAsync(CancellationToken cancellationToken = default) =>
        ReadAuditTipAnchorAsync(cancellationToken);

    public ValueTask<UnitResult> AdvanceTipAsync(long sequence, string previousDigestHex, string entryDigestHex,
        CancellationToken cancellationToken = default) =>
        AdvanceAuditTipAnchorAsync(sequence, previousDigestHex, entryDigestHex, cancellationToken);

    public ValueTask<UnitResult> AdvanceAuditTipAnchorAsync(long nextSequence, string expectedPreviousDigestHex,
        string newTipDigestHex, CancellationToken cancellationToken = default) =>
        ExecuteAsync(AnchorAdvanceAuditTip, cancellationToken, JsonSerializer.Serialize(
            new(nextSequence, expectedPreviousDigestHex, newTipDigestHex), Json.AnchorAdvanceAuditTipRequest));

    // SECURITY INVARIANT: INV-ROOT-ANCHORS
    // Only explicit JSON null means absent. An unavailable or malformed anchor is never an unpinned one.
    public async ValueTask<Result<(long Sequence, string DigestHex)?>> ReadAuditTipAnchorAsync(
        CancellationToken cancellationToken = default)
    {
        var result = await QueryOptionalAsync(AnchorReadAuditTip, Json.AuditTipAnchor, cancellationToken);
        return result.Ensure(ValidAuditTip, _ => InvalidReply())
            .Map<(long, string)?>(tip => tip is null ? null : (tip.Sequence, tip.TipSha256Hex));
    }

    public async ValueTask<Result<string?>> ReadBaselineDigestAnchorAsync(CancellationToken cancellationToken = default)
    {
        var result = await QueryOptionalAsync(AnchorReadBaselineDigest, Json.BaselineDigestAnchor, cancellationToken);
        return result.Ensure(ValidBaseline, _ => InvalidReply()).Map(anchor => anchor?.DigestSha256Hex);
    }

    private static bool IsDigest(string text) => text.Length == NetworkLimits.DigestHexLength && text.All(char.IsAsciiHexDigitLower);

    private static bool ValidAuditTip(AuditTipAnchor? tip) => tip is null ||
        tip.SchemaVersion == 1 && tip.Sequence > 0 && IsDigest(tip.TipSha256Hex) && tip.UpdatedAtUtc.Offset == TimeSpan.Zero;

    private static bool ValidBaseline(BaselineDigestAnchor? anchor) => anchor is null ||
        anchor.SchemaVersion == 1 && IsDigest(anchor.DigestSha256Hex) && anchor.ApprovedAtUtc.Offset == TimeSpan.Zero &&
        !string.IsNullOrWhiteSpace(anchor.ApprovedByCaller) && anchor.ApprovedByCaller.Length <= 128 &&
        !anchor.ApprovedByCaller.Any(char.IsControl);

    private async ValueTask<UnitResult> ExecuteAsync(IpcCommandKind command, CancellationToken cancellationToken,
        string? payload = null)
    {
        var result = await ExchangeAsync(command, payload, cancellationToken);
        if (result.IsFailure)
        {
            return result.Error;
        }

        return result.Value.PayloadJson is null ? UnitResult.Success() : InvalidReply();
    }

    private async ValueTask<Result<T>> QueryAsync<T>(IpcCommandKind command, JsonTypeInfo<T> type,
        CancellationToken cancellationToken, string? payload = null) where T : class
    {
        var result = await QueryOptionalAsync(command, type, cancellationToken, payload);
        if (result.IsFailure)
        {
            return result.Error;
        }

        return result.Value is { } value ? value : InvalidReply();
    }

    private async ValueTask<Result<T?>> QueryOptionalAsync<T>(IpcCommandKind command, JsonTypeInfo<T> type,
        CancellationToken cancellationToken, string? payload = null) where T : class
    {
        var result = await ExchangeAsync(command, payload, cancellationToken);
        if (result.IsFailure)
        {
            return result.Error;
        }

        try
        {
            return result.Value.PayloadJson is { } body ? JsonSerializer.Deserialize(body, type) : InvalidReply();
        }
        catch (JsonException)
        {
            return InvalidReply();
        }
    }

    // SECURITY INVARIANT: INV-IPC-BOUNDED
    // The same per-command deadline covers connect, write and exact reads. No caller chooses the socket kind.
    private async ValueTask<Result<IpcResponseFrame>> ExchangeAsync(IpcCommandKind command, string? payload,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!Path.IsPathFullyQualified(socketPath) || socketPath.Contains('\0'))
        {
            return new UnavailableError("Invalid supervisor socket path.");
        }

        if (payload?.Length > IpcSocketPolicy.MaxFrameBytes(Channel))
        {
            return new InvalidValueError("Request exceeds the IPC limit.");
        }

        using var timeout = new CancellationTokenSource(IpcSocketPolicy.DeadlineFor(command), _clock);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken);
        var id = Guid.CreateVersion7(_clock.GetUtcNow()).ToString("N");
        var request = new IpcRequestFrame(IpcSocketPolicy.ProtocolVersion, command, id, payload);
        var encoded = IpcFraming.EncodeRequest(request, Channel);
        if (!encoded.TryGetValue(out var bytes))
        {
            return encoded.Error;
        }

        try
        {
            using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath), linked.Token);
            using var stream = new NetworkStream(socket);
            await stream.WriteAsync(bytes, linked.Token);
            var header = new byte[IpcSocketPolicy.FrameHeaderBytes];
            await stream.ReadExactlyAsync(header, linked.Token);
            var length = IpcFraming.ReadPayloadLength(header, Channel);
            if (length.IsFailure)
            {
                return length.Error;
            }

            var buffer = new byte[length.Value];
            await stream.ReadExactlyAsync(buffer, linked.Token);
            return DecodeReply(buffer, id);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new TimeoutError("The supervisor did not respond before the deadline.");
        }
        catch (Exception ex) when (ex is SocketException or IOException or ArgumentException or UnauthorizedAccessException)
        {
            return new UnavailableError("The supervisor socket is unavailable.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static Result<IpcResponseFrame> DecodeReply(ReadOnlySpan<byte> buffer, string id)
    {
        var decoded = IpcFraming.DecodeResponsePayload(buffer, Channel);
        if (!decoded.TryGetValue(out var frame) || frame.RequestId != id || frame.Ok == (frame.Error is not null))
        {
            return InvalidReply();
        }

        if (frame.Error is { } error)
        {
            // Never relay peer-controlled diagnostics or details.
            return frame.PayloadJson is null && error.Code != ErrorCode.None && Enum.IsDefined(error.Code)
                ? new IpcErrorDto(error.Code, "The supervisor refused the operation.").ToError()
                : InvalidReply();
        }

        return frame;
    }

    private static ProtocolViolationError InvalidReply() => new("Invalid supervisor response.");
}
