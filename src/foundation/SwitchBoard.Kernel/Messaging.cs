namespace SwitchBoard.Kernel;

/// <summary>
/// Marker interface for every application request dispatched through the message bus.
/// </summary>
public interface IRequest<TResult>;

/// <summary>
/// Read-only query message returning <typeparamref name="TResult"/>.
/// </summary>
public interface IQuery<TResult> : IRequest<TResult>;

/// <summary>
/// State-changing command message returning <typeparamref name="TResult"/>.
/// </summary>
public interface ICommand<TResult> : IRequest<TResult>;

/// <summary>
/// Categories of audited control actions.
/// </summary>
public enum ControlActionKind
{
    AccessTokenIssued = 1,
    AccessTokenRevoked = 2,
    EngineStarted = 3,
    EngineStopped = 4,
    EngineReloaded = 5,
    EngineRestarted = 6,
    ConfigurationApplied = 7,
    ConfigurationRolledBack = 8,
    ProxySelected = 9,
    RecoveryModeChanged = 10,
    RecoveryCircuitReset = 11,
    GuardUnsealed = 12,
    BaselineApproved = 13,
    PostureRegressed = 14,
    TamperingDriftDetected = 15,
    BaselineAnchorMismatch = 16,
    RecoveryActionRecorded = 17,
    PreferencesUpdated = 18,
}

/// <summary>
/// Control command that automatically records a chained audit entry when dispatched.
/// </summary>
public interface IControlCommand
{
    ControlActionKind ActionKind { get; }

    string Target { get; }
}

/// <summary>
/// Past-tense domain event returned by an aggregate method when state changes.
/// </summary>
public abstract record DomainEvent(DateTimeOffset OccurredAtUtc);
