using SwitchBoard.Kernel;
using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Contracts.Preferences;

namespace SwitchBoard.Platform.Abstractions;

/// <summary>
/// Explicit, reflection-free in-process message bus for SwitchBoard use cases (ADR-011).
/// </summary>
public interface IMessageBus
{
    ValueTask<TResult> SendAsync<TResult>(IRequest<TResult> request, CancellationToken cancellationToken = default);

    ValueTask PublishAsync(DomainEvent domainEvent, CancellationToken cancellationToken = default);
}

/// <summary>
/// Context carried alongside an audited control command.
/// </summary>
public sealed record ControlActionContext(ActorDto Actor, string RequestId, DateTimeOffset RequestedAtUtc);

/// <summary>
/// Control command carrying the authenticated actor context for automatic chained auditing.
/// </summary>
public interface IAuditedCommand : IControlCommand
{
    ControlActionContext Context { get; }

    string? DescribeAuditDetail(object? outcome, Error? failure) => null;
}

/// <summary>
/// Storage path boundary owned by the composition root.
/// </summary>
public interface IStorageLocation
{
    string StoreFilePath { get; }
}

/// <summary>
/// Schema migration unit owned by an owner's persistence adapter.
/// </summary>
public interface IStoreMigration
{
    string OwnerName { get; }

    int TargetVersion { get; }

    IReadOnlyList<string> Statements { get; }
}

/// <summary>
/// Monotonic audit anchor boundary backed by the privileged supervisor.
/// </summary>
public interface IAuditAnchorPort
{
    ValueTask<Result<(long Sequence, string DigestHex)?>> ReadTipAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> AdvanceTipAsync(
        long sequence,
        string previousDigestHex,
        string entryDigestHex,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Chained audit writer for autonomous system security and recovery events emitted by module FSMs.
/// </summary>
public interface ISystemAuditRecorder
{
    ValueTask<Result<bool>> RecordSystemEventAsync(
        ControlActionKind actionKind,
        string target,
        bool succeeded,
        string? detail = null,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Bounded append-only transition telemetry store shared across all owners via Platform's public face.
/// </summary>
public interface IFsmTransitionStore
{
    ValueTask<UnitResult> RecordAsync(FsmTransitionRecord record, CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<FsmTransitionRecord>>> QueryRecentAsync(
        string? machineName = null,
        int limit = 100,
        bool changesOnly = false,
        CancellationToken cancellationToken = default);

    ValueTask<Result<int>> TrimAsync(DateTimeOffset nowUtc, CancellationToken cancellationToken = default);
}

/// <summary>
/// Real-time permission-scoped daemon event pushed to subscribed browser clients.
/// </summary>
public sealed record DaemonStreamEvent(
    string EventKind,
    AccessPermission RequiredPermission,
    DateTimeOffset OccurredAtUtc,
    string Summary,
    string? PayloadJson = null);

/// <summary>
/// Monotonic stream epoch and sequence watermark paired with REST snapshots and SSE frames (ADR-013).
/// </summary>
public sealed record StreamWatermarkDto(string Epoch, long Sequence);

/// <summary>
/// Sequenced daemon stream event carrying its epoch and monotonic SSE ID.
/// </summary>
public sealed record StreamedDaemonEvent(
    string Epoch,
    long Sequence,
    DaemonStreamEvent Event)
{
    public string EventId => $"{Epoch}:{Sequence}";
}

/// <summary>
/// Bounded permission-filtered replay outcome for SSE <c>Last-Event-ID</c> reconnection.
/// </summary>
public sealed record StreamReplayResult(
    StreamWatermarkDto Watermark,
    bool ResyncRequired,
    IReadOnlyList<StreamedDaemonEvent> Events);

/// <summary>
/// Bounded live event stream fan-out hub enforcing a hard subscriber cap, monotonic watermarks, and permission filtering.
/// </summary>
public interface IEventStreamHub
{
    int ActiveSubscriberCount { get; }

    StreamWatermarkDto CurrentWatermark => new("0", 0);

    void Publish(DaemonStreamEvent streamEvent);

    Result<IAsyncEnumerable<DaemonStreamEvent>> Subscribe(
        AccessPermission permission,
        CancellationToken cancellationToken = default);

    Result<IAsyncEnumerable<StreamedDaemonEvent>> SubscribeSequenced(
        AccessPermission permission,
        CancellationToken cancellationToken = default) =>
        new UnavailableError("Sequenced stream subscription is not implemented.");

    StreamReplayResult ReplaySince(string? lastEventId, AccessPermission permission) =>
        new(CurrentWatermark, ResyncRequired: !string.IsNullOrEmpty(lastEventId), []);
}

/// <summary>
/// One-time browser login nonce returned to the local operator CLI for fragment exchange.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts secret nonce in ToString().
public sealed record IssuedLoginNonceDto(string Nonce, DateTimeOffset ExpiresAtUtc)
{
    public override string ToString() => $"IssuedLoginNonceDto(ExpiresAtUtc={ExpiresAtUtc:O})";
}

/// <summary>
/// Authenticated browser session state including its session-bound CSRF token.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts session and CSRF tokens in ToString().
public sealed record BrowserSessionDto(
    string SessionId,
    string CsrfToken,
    ActorDto Actor,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset ExpiresAtUtc)
{
    public override string ToString() => $"BrowserSessionDto(Actor={Actor.Identifier}, Permission={Actor.Permission})";
}

/// <summary>
/// Issued API access token metadata plus one-time plaintext bearer token returned strictly at issuance.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Redacts plaintext secret in ToString().
public sealed record IssuedAccessTokenDto(AccessTokenDto Token, string PlaintextSecret)
{
    public override string ToString() => $"IssuedAccessTokenDto(Id={Token.Id:D}, Label={Token.Label})";
}

/// <summary>
/// Paged audit query answer carrying chained entries, retention drop accounting, and anchor tip status.
/// </summary>
public sealed record AuditQueryResultDto(
    IReadOnlyList<ControlAuditEntryDto> Entries,
    long TipSequence,
    string TipDigestHex,
    long DroppedWithinFloorCount,
    long? LastDroppedSequence,
    string? LastDroppedDigestHex,
    long? RootAnchorSequence,
    string? RootAnchorDigestHex,
    bool RootAnchorAvailable);

/// <summary>
/// Outcome of streaming O(1)-memory cryptographic audit chain and root-anchor verification.
/// </summary>
public sealed record AuditVerificationResultDto(
    bool ChainValid,
    bool AnchorMatched,
    bool AnchorAvailable,
    long VerifiedEntryCount,
    long TipSequence,
    string TipDigestHex,
    long DroppedWithinFloorCount,
    string? FailureDetail = null,
    bool AnchorGap = false);

public sealed record ListAccessTokensQuery : IQuery<Result<IReadOnlyList<AccessTokenDto>>>;

public sealed record AuthenticateBearerTokenQuery(string PlaintextToken) : IQuery<Result<ActorDto>>
{
    public override string ToString() => "AuthenticateBearerTokenQuery([REDACTED])";
}

public sealed record IssueAccessTokenCommand(
    string Label,
    AccessPermission Permission,
    DateTimeOffset? ExpiresAtUtc,
    ControlActionContext Context)
    : ICommand<Result<IssuedAccessTokenDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.AccessTokenIssued;

    public string Target => $"access-token:{Label}";

    // SECURITY INVARIANT: INV-SECRETS-ISOLATED
    // Never include PlaintextSecret in audit detail.
    public string? DescribeAuditDetail(object? outcome, Error? failure)
    {
        var expires = ExpiresAtUtc.HasValue
            ? FormattableString.Invariant($"{ExpiresAtUtc.Value:O}")
            : "never";
        if (failure is null && outcome is IssuedAccessTokenDto issued)
        {
            return FormattableString.Invariant($"permission={Permission}, expires={expires}, id={issued.Token.Id:D}");
        }

        return FormattableString.Invariant($"permission={Permission}, expires={expires}");
    }
}

public sealed record RevokeAccessTokenCommand(
    Guid TokenId,
    ControlActionContext Context)
    : ICommand<UnitResult>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.AccessTokenRevoked;

    public string Target => $"access-token:{TokenId:D}";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null ? "token revoked" : "token revocation";
}

public sealed record QueryAuditLogQuery(long AfterSequence = 0, int Limit = 100)
    : IQuery<Result<AuditQueryResultDto>>;

public sealed record VerifyAuditChainCommand : ICommand<Result<AuditVerificationResultDto>>;

public sealed record QueryFsmTransitionsQuery(string? MachineName = null, int Limit = 100, bool ChangesOnly = false)
    : IQuery<Result<IReadOnlyList<FsmTransitionRecord>>>;

public sealed record IssueLoginNonceCommand(ActorDto Actor) : ICommand<Result<IssuedLoginNonceDto>>;

public sealed record ExchangeLoginNonceCommand(string Nonce) : ICommand<Result<BrowserSessionDto>>
{
    public override string ToString() => "ExchangeLoginNonceCommand([REDACTED])";
}

public sealed record GetBrowserSessionQuery(string SessionId) : IQuery<Result<BrowserSessionDto>>
{
    public override string ToString() => "GetBrowserSessionQuery([REDACTED])";
}

public sealed record LogoutBrowserSessionCommand(string SessionId) : ICommand<UnitResult>
{
    public override string ToString() => "LogoutBrowserSessionCommand([REDACTED])";
}

/// <summary>
/// Unprivileged signed release-feed inspection port (never performs installation or cutover).
/// </summary>
public interface IUpdateFeedPort
{
    ValueTask<Result<UpdateStatusDto>> GetStatusAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<UpdateStatusDto>> CheckNowAsync(CancellationToken cancellationToken = default);
}

public sealed record GetUpdateStatusQuery : IQuery<Result<UpdateStatusDto>>;

public sealed record CheckForUpdateCommand : ICommand<Result<UpdateStatusDto>>;

public sealed record GetUserPreferencesQuery : IQuery<Result<UserPreferencesDto>>;

public sealed record UpdateUserPreferencesCommand(
    string TimeZone,
    ControlActionContext Context)
    : ICommand<Result<UserPreferencesDto>>, IAuditedCommand
{
    public ControlActionKind ActionKind => ControlActionKind.PreferencesUpdated;

    public string Target => "platform-preferences";

    public string? DescribeAuditDetail(object? outcome, Error? failure) =>
        failure is null && outcome is UserPreferencesDto updated
            ? FormattableString.Invariant($"timezone={updated.TimeZone}")
            : "preferences update";
}
