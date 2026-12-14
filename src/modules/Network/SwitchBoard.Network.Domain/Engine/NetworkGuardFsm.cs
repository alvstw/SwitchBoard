using SwitchBoard.Kernel.Fsm;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Domain.Engine;

public enum GuardPhase
{
    Open = 1,
    Activating = 2,
    GuardTunnelActive = 3,
    HoldingOnFault = 4,
    Unsealing = 5,
    FaultedOpen = 6,
}

public sealed record GuardState(
    GuardPhase Phase,
    long OperationId = 0,
    GuardMode ConfiguredMode = GuardMode.GuardTunnel,
    GuardFaultPolicy FaultPolicy = GuardFaultPolicy.HoldUntilUnseal,
    TimeSpan? FaultReleaseTimeout = null,
    bool BlockIpv6 = true,
    string? GuardInterfaceName = null,
    string? SessionDnsKey = null,
    bool ExpectsSessionDns = false,
    bool TunnelOpened = false,
    bool DnsRegistered = false,
    long DroppedPacketCount = 0,
    GuardPhase TargetAfterUnseal = GuardPhase.Open)
{
    public TimeSpan EffectiveFaultReleaseTimeout => FaultReleaseTimeout ?? NetworkGuardFsm.DefaultFaultReleaseTimeout;

    public static GuardState Initial { get; } = new(
        GuardPhase.Open,
        OperationId: 0,
        ConfiguredMode: GuardMode.GuardTunnel,
        FaultPolicy: GuardFaultPolicy.HoldUntilUnseal,
        FaultReleaseTimeout: TimeSpan.FromSeconds(30),
        BlockIpv6: true);
}

public abstract record GuardEvent;

public sealed record ConfigureGuard(GuardMode Mode, GuardFaultPolicy FaultPolicy, TimeSpan FaultReleaseTimeout, bool BlockIpv6) : GuardEvent;
public sealed record ReconfigureActiveGuard(
    long OperationId,
    GuardFaultPolicy FaultPolicy,
    TimeSpan FaultReleaseTimeout,
    bool BlockIpv6,
    string? SessionDnsKey) : GuardEvent;
public sealed record ActivateGuard(long OperationId, bool BlockIpv6, string? DnsTarget) : GuardEvent;
public sealed record GuardTunnelOpened(long OperationId, string InterfaceName) : GuardEvent;
public sealed record SessionDnsRegistered(long OperationId, string SessionDnsKey) : GuardEvent;
public sealed record GuardActivationFailed(long OperationId, string Reason) : GuardEvent;
public sealed record GuardPacketsDropped(long DeltaCount) : GuardEvent;
public sealed record GuardEngineFaulted : GuardEvent;
public sealed record GuardFaultTimeoutElapsed : GuardEvent;
public sealed record GuardEngineRecovered(long OperationId) : GuardEvent;
public sealed record UnsealRequested(string Caller) : GuardEvent;
public sealed record EmergencyUnseal(string Caller) : GuardEvent;
public sealed record GuardTeardownCompleted(long OperationId) : GuardEvent;
public sealed record GuardTeardownPartialFailure(long OperationId, string Detail) : GuardEvent;

public abstract record GuardEffect;

public sealed record OpenGuardTunnelEffect(long OperationId, bool BlockIpv6) : GuardEffect;
public sealed record CloseGuardTunnelEffect : GuardEffect;
public sealed record StartSessionDnsOverrideEffect(long OperationId, string DnsTarget) : GuardEffect;
public sealed record StopSessionDnsOverrideEffect : GuardEffect;
public sealed record NotifyGuardReadyEffect(long OperationId, bool Active) : GuardEffect;
public sealed record NotifyGuardFailedEffect(long OperationId, string Reason) : GuardEffect;
public sealed record StartFaultReleaseTimerEffect(TimeSpan Duration) : GuardEffect;
public sealed record CancelFaultReleaseTimerEffect : GuardEffect;
public sealed record CancelAllGuardTimersEffect : GuardEffect;
public sealed record RestoreSystemProxyIfActiveEffect : GuardEffect;
public sealed record PublishGuardStatusEffect : GuardEffect;
public sealed record PublishGuardAlertEffect(string Message) : GuardEffect;
public sealed record RecordGuardAuditEffect(string Action, string? Detail = null) : GuardEffect;

/// <summary>
/// Pure total FSM owning the session-scoped guard tunnel, synthetic session DNS override,
/// observed readiness gating, and unconditional idempotent unseal.
/// </summary>
public static class NetworkGuardFsm
{
    public const string Name = "NetworkGuardFsm";
    public static readonly TimeSpan MinFaultReleaseTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan MaxFaultReleaseTimeout = TimeSpan.FromSeconds(3600);
    public static readonly TimeSpan DefaultFaultReleaseTimeout = TimeSpan.FromSeconds(30);

    public static bool IsValidConfiguration(
        GuardMode mode,
        GuardFaultPolicy faultPolicy,
        TimeSpan faultReleaseTimeout) =>
        Enum.IsDefined(mode)
        && Enum.IsDefined(faultPolicy)
        && faultReleaseTimeout >= MinFaultReleaseTimeout
        && faultReleaseTimeout <= MaxFaultReleaseTimeout;

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // UnsealRequested and EmergencyUnseal are unconditionally accepted from EVERY phase (including Open and Unsealing),
    // increment OperationId to invalidate stale Activating callbacks, and tear down the guard tunnel, session DNS,
    // and SystemProxy overrides idempotently.
    public static TransitionResult<GuardState, GuardEffect> Step(
        GuardState state,
        GuardEvent evt,
        FsmClock clock)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(evt);

        var eventName = evt.GetType().Name;
        var fromName = state.Phase.ToString();

        if (evt is UnsealRequested or EmergencyUnseal)
        {
            var rawCaller = evt is UnsealRequested u ? u.Caller : ((EmergencyUnseal)evt).Caller;
            var caller = string.IsNullOrWhiteSpace(rawCaller) ? "unknown" : rawCaller;
            var nextOpId = state.OperationId + 1;

            return Accept(
                state with
                {
                    Phase = GuardPhase.Unsealing,
                    OperationId = nextOpId,
                    TargetAfterUnseal = GuardPhase.Open,
                    GuardInterfaceName = null,
                    SessionDnsKey = null,
                    ExpectsSessionDns = false,
                    TunnelOpened = false,
                    DnsRegistered = false,
                },
                fromName,
                eventName,
                clock,
                [
                    new CancelAllGuardTimersEffect(),
                    new CloseGuardTunnelEffect(),
                    new StopSessionDnsOverrideEffect(),
                    new RestoreSystemProxyIfActiveEffect(),
                    new RecordGuardAuditEffect("GuardUnsealed", caller),
                ]);
        }

        // SECURITY INVARIANT: INV-FSM-TOTAL
        return (state.Phase, evt) switch
        {
            (GuardPhase.Open or GuardPhase.FaultedOpen, ConfigureGuard cfg)
                when IsValidConfiguration(cfg.Mode, cfg.FaultPolicy, cfg.FaultReleaseTimeout) => Accept(
                state with
                {
                    ConfiguredMode = cfg.Mode,
                    FaultPolicy = cfg.FaultPolicy,
                    FaultReleaseTimeout = cfg.FaultReleaseTimeout,
                    BlockIpv6 = cfg.BlockIpv6,
                },
                fromName,
                eventName,
                clock,
                [new PublishGuardStatusEffect()]),

            (GuardPhase.GuardTunnelActive, ConfigureGuard cfg)
                when IsValidConfiguration(cfg.Mode, cfg.FaultPolicy, cfg.FaultReleaseTimeout)
                     && cfg.Mode == state.ConfiguredMode
                     && cfg.BlockIpv6 == state.BlockIpv6 => Accept(
                state with
                {
                    FaultPolicy = cfg.FaultPolicy,
                    FaultReleaseTimeout = cfg.FaultReleaseTimeout,
                },
                fromName,
                eventName,
                clock,
                [new PublishGuardStatusEffect()]),

            // SECURITY INVARIANT: INV-GUARD-SELFHEAL
            // Active GuardTunnel reconfiguration happens strictly in place without closing utun_guard.
            // While HoldingOnFault, cancel any stale fault timer and re-arm only if the updated policy releases on timeout.
            (GuardPhase.GuardTunnelActive or GuardPhase.HoldingOnFault, ReconfigureActiveGuard reconfig)
                when reconfig.OperationId == state.OperationId
                     && state.ConfiguredMode == GuardMode.GuardTunnel
                     && state.TunnelOpened
                     && IsValidConfiguration(GuardMode.GuardTunnel, reconfig.FaultPolicy, reconfig.FaultReleaseTimeout)
                     && (reconfig.SessionDnsKey is null || !string.IsNullOrWhiteSpace(reconfig.SessionDnsKey)) => Accept(
                state with
                {
                    FaultPolicy = reconfig.FaultPolicy,
                    FaultReleaseTimeout = reconfig.FaultReleaseTimeout,
                    BlockIpv6 = reconfig.BlockIpv6,
                    SessionDnsKey = reconfig.SessionDnsKey,
                    ExpectsSessionDns = reconfig.SessionDnsKey is not null,
                    DnsRegistered = reconfig.SessionDnsKey is not null,
                },
                fromName,
                eventName,
                clock,
                state.Phase == GuardPhase.HoldingOnFault
                    ? (reconfig.FaultPolicy == GuardFaultPolicy.ReleaseAfterTimeout
                        ? [new CancelAllGuardTimersEffect(), new StartFaultReleaseTimerEffect(reconfig.FaultReleaseTimeout), new PublishGuardStatusEffect()]
                        : [new CancelAllGuardTimersEffect(), new PublishGuardStatusEffect()])
                    : [new PublishGuardStatusEffect()]),

            (GuardPhase.Open, ActivateGuard activate)
                when state.ConfiguredMode == GuardMode.Off && activate.OperationId > state.OperationId => Accept(
                state with { OperationId = activate.OperationId },
                fromName,
                eventName,
                clock,
                [new NotifyGuardReadyEffect(activate.OperationId, Active: false)]),

            (GuardPhase.Open or GuardPhase.FaultedOpen, ActivateGuard activate)
                when state.ConfiguredMode == GuardMode.GuardTunnel && activate.OperationId > state.OperationId =>
                StartActivation(state, activate, fromName, eventName, clock),

            (GuardPhase.Activating, GuardTunnelOpened opened)
                when opened.OperationId == state.OperationId && !string.IsNullOrWhiteSpace(opened.InterfaceName) =>
                HandleTunnelOpened(state, opened, fromName, eventName, clock),

            (GuardPhase.Activating, SessionDnsRegistered dns)
                when dns.OperationId == state.OperationId && !string.IsNullOrWhiteSpace(dns.SessionDnsKey) =>
                HandleSessionDnsRegistered(state, dns, fromName, eventName, clock),

            (GuardPhase.Activating or GuardPhase.GuardTunnelActive, GuardActivationFailed failed)
                when failed.OperationId == state.OperationId => Accept(
                state with
                {
                    Phase = GuardPhase.FaultedOpen,
                    GuardInterfaceName = null,
                    SessionDnsKey = null,
                    ExpectsSessionDns = false,
                    TunnelOpened = false,
                    DnsRegistered = false,
                },
                fromName,
                eventName,
                clock,
                [
                    new CloseGuardTunnelEffect(),
                    new StopSessionDnsOverrideEffect(),
                    new NotifyGuardFailedEffect(failed.OperationId, failed.Reason),
                    new RecordGuardAuditEffect("GuardActivationFailed", failed.Reason),
                ]),

            (GuardPhase.GuardTunnelActive, GuardPacketsDropped dropped) when dropped.DeltaCount >= 0 => Accept(
                state with { DroppedPacketCount = state.DroppedPacketCount + dropped.DeltaCount },
                fromName,
                eventName,
                clock,
                []),

            (GuardPhase.Activating or GuardPhase.GuardTunnelActive, GuardEngineFaulted)
                when state.FaultPolicy == GuardFaultPolicy.HoldUntilUnseal => Accept(
                state with { Phase = GuardPhase.HoldingOnFault },
                fromName,
                eventName,
                clock,
                [
                    new RecordGuardAuditEffect("GuardHoldingOnFault"),
                    new PublishGuardAlertEffect("Engine faulted; run switchboard unseal or apply repaired config"),
                ]),

            (GuardPhase.Activating or GuardPhase.GuardTunnelActive, GuardEngineFaulted)
                when state.FaultPolicy == GuardFaultPolicy.ReleaseAfterTimeout => Accept(
                state with { Phase = GuardPhase.HoldingOnFault },
                fromName,
                eventName,
                clock,
                [
                    new StartFaultReleaseTimerEffect(state.EffectiveFaultReleaseTimeout),
                    new RecordGuardAuditEffect("GuardHoldingWithTimeout"),
                ]),

            (GuardPhase.HoldingOnFault, GuardFaultTimeoutElapsed)
                when state.FaultPolicy == GuardFaultPolicy.ReleaseAfterTimeout => Accept(
                state with
                {
                    Phase = GuardPhase.Unsealing,
                    OperationId = state.OperationId + 1,
                    TargetAfterUnseal = GuardPhase.FaultedOpen,
                    GuardInterfaceName = null,
                    SessionDnsKey = null,
                    ExpectsSessionDns = false,
                    TunnelOpened = false,
                    DnsRegistered = false,
                },
                fromName,
                eventName,
                clock,
                [
                    new CloseGuardTunnelEffect(),
                    new StopSessionDnsOverrideEffect(),
                    new RestoreSystemProxyIfActiveEffect(),
                    new RecordGuardAuditEffect("EngineFaultedUnsealed"),
                ]),

            (GuardPhase.HoldingOnFault, GuardEngineRecovered recovered)
                when recovered.OperationId >= state.OperationId
                     && state.TunnelOpened
                     && (!state.ExpectsSessionDns || state.DnsRegistered) => Accept(
                state with
                {
                    Phase = GuardPhase.GuardTunnelActive,
                    OperationId = recovered.OperationId,
                },
                fromName,
                eventName,
                clock,
                [new CancelFaultReleaseTimerEffect(), new PublishGuardStatusEffect()]),

            (GuardPhase.Unsealing, GuardTeardownCompleted completed)
                when completed.OperationId == state.OperationId => Accept(
                state with { Phase = state.TargetAfterUnseal },
                fromName,
                eventName,
                clock,
                [new PublishGuardStatusEffect()]),

            (GuardPhase.Unsealing, GuardTeardownPartialFailure partial)
                when partial.OperationId == state.OperationId => Accept(
                state with { Phase = GuardPhase.FaultedOpen },
                fromName,
                eventName,
                clock,
                [
                    new RecordGuardAuditEffect("GuardTeardownPartialFailure", partial.Detail),
                    new PublishGuardAlertEffect(partial.Detail),
                ]),

            _ => TransitionResult<GuardState, GuardEffect>.Reject(
                Name,
                fromName,
                eventName,
                state,
                clock,
                operationId: state.OperationId,
                detail: $"Event {eventName} is not valid in phase {fromName}."),
        };
    }

    private static TransitionResult<GuardState, GuardEffect> StartActivation(
        GuardState state,
        ActivateGuard activate,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var effects = new List<GuardEffect>
        {
            new OpenGuardTunnelEffect(activate.OperationId, activate.BlockIpv6),
        };

        var expectsSessionDns = false;
        if (activate.DnsTarget is { } dnsTarget && !string.IsNullOrWhiteSpace(dnsTarget))
        {
            expectsSessionDns = true;
            effects.Add(new StartSessionDnsOverrideEffect(activate.OperationId, dnsTarget));
        }

        return Accept(
            state with
            {
                Phase = GuardPhase.Activating,
                OperationId = activate.OperationId,
                BlockIpv6 = activate.BlockIpv6,
                GuardInterfaceName = null,
                SessionDnsKey = null,
                ExpectsSessionDns = expectsSessionDns,
                TunnelOpened = false,
                DnsRegistered = false,
            },
            fromName,
            eventName,
            clock,
            effects);
    }

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // GuardTunnelActive and NotifyGuardReady are emitted only after both the guard tunnel and any required session DNS override are observed ready.
    private static TransitionResult<GuardState, GuardEffect> HandleTunnelOpened(
        GuardState state,
        GuardTunnelOpened opened,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var ready = !state.ExpectsSessionDns || state.DnsRegistered;
        var next = state with
        {
            Phase = ready ? GuardPhase.GuardTunnelActive : GuardPhase.Activating,
            TunnelOpened = true,
            GuardInterfaceName = opened.InterfaceName,
        };

        IReadOnlyList<GuardEffect> effects = ready
            ? [new NotifyGuardReadyEffect(opened.OperationId, Active: true), new PublishGuardStatusEffect()]
            : [];

        return Accept(next, fromName, eventName, clock, effects);
    }

    private static TransitionResult<GuardState, GuardEffect> HandleSessionDnsRegistered(
        GuardState state,
        SessionDnsRegistered dns,
        string fromName,
        string eventName,
        FsmClock clock)
    {
        var ready = state.TunnelOpened;
        var next = state with
        {
            Phase = ready ? GuardPhase.GuardTunnelActive : GuardPhase.Activating,
            DnsRegistered = true,
            SessionDnsKey = dns.SessionDnsKey,
        };

        IReadOnlyList<GuardEffect> effects = ready
            ? [new NotifyGuardReadyEffect(dns.OperationId, Active: true), new PublishGuardStatusEffect()]
            : [];

        return Accept(next, fromName, eventName, clock, effects);
    }

    private static TransitionResult<GuardState, GuardEffect> Accept(
        GuardState next,
        string fromName,
        string eventName,
        FsmClock clock,
        IReadOnlyList<GuardEffect> effects) =>
        TransitionResult<GuardState, GuardEffect>.Accept(
            Name,
            fromName,
            eventName,
            next.Phase.ToString(),
            next,
            effects,
            clock,
            operationId: next.OperationId);
}
