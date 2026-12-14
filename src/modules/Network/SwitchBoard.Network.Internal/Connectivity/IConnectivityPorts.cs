using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// Structured read-only observation of this Mac's routing table.
/// </summary>
public sealed record RouteSurveySnapshot(
    DateTimeOffset ObservedAtUtc,
    string? PrimaryInterface,
    bool Truncated,
    IReadOnlyList<ObservedRouteDto> Routes);

/// <summary>
/// Read-only snapshot of this Mac's primary active network interface and DNS state.
/// </summary>
public sealed record PrimaryInterfaceSnapshot(
    DateTimeOffset ObservedAtUtc,
    string? PrimaryInterfaceName,
    string? PrimaryServiceId,
    bool LinkUp,
    IReadOnlyList<string> ActiveDnsServers);

/// <summary>
/// Read-only operating system route table and active-interface observation boundary.
/// </summary>
public interface IRouteSurveyGateway
{
    ValueTask<Result<IReadOnlyList<string>>> ObserveRouteTableAsync(CancellationToken cancellationToken = default);

    ValueTask<Result<RouteSurveySnapshot>> ObserveStructuredRoutesAsync(
        int maxRoutes = 2048,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Read-only observer for primary interface state and passive network/wake signals.
/// </summary>
public interface IPrimaryInterfaceObserver
{
    ValueTask<Result<PrimaryInterfaceSnapshot>> ObservePrimaryInterfaceAsync(
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Unprivileged outbound HTTPS/443 probe checking direct path reachability (never raw UDP/53).
/// </summary>
public interface IDirectPathProbe
{
    ValueTask<Result<ProbeOutcome>> ProbeDirectPathAsync(
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Unprivileged local DNS pre-resolution validator ensuring an outbound HTTPS hostname resolves
/// exclusively to public IPv4/IPv6 addresses before forwarding a single-exit delay test (ADR-017 4B).
/// </summary>
public interface IOutboundHostValidator
{
    ValueTask<UnitResult> ValidatePublicHostAsync(
        Uri uri,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Durable recovery state combining policy, independent circuit-breaker latch, and persisted action timestamps.
/// </summary>
public sealed record PersistedRecoveryState(
    RecoveryPolicy Policy,
    IReadOnlyList<DateTimeOffset> ActionTimestampsUtc);

/// <summary>
/// Persistence boundary for the <see cref="RecoveryPolicy"/> aggregate and durable rate-limit history.
/// </summary>
public interface IRecoveryPolicyRepository
{
    ValueTask<Result<RecoveryPolicy?>> LoadAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveAsync(RecoveryPolicy policy, CancellationToken cancellationToken = default);

    ValueTask<Result<PersistedRecoveryState?>> LoadStateAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveStateAsync(
        RecoveryPolicy policy,
        IReadOnlyList<DateTimeOffset> actionTimestampsUtc,
        CancellationToken cancellationToken = default);
}
