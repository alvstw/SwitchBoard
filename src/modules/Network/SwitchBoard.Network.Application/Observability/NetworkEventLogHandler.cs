using Microsoft.Extensions.Logging;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Application.Observability;

/// <summary>
/// Subscribes to the network module's domain events and writes them to the operational log, so changes to
/// routing are visible where the daemon's output is collected, independently of the audit store. Events carry
/// no secrets, so they are logged as they are.
/// </summary>
public static class NetworkEventLogHandler
{
    public static void Handle(ProxySelected selected, ILogger logger) => logger.LogInformation(
        "Proxy group {Group} now uses {Current}; it used {Previous}.",
        selected.Group,
        selected.Current,
        selected.Previous ?? "nothing");

    public static void Handle(EngineUiOpened opened, ILogger logger) => logger.LogWarning(
        "The engine UI gateway is open at {Address} until {ExpiresAt}. Its holder can steer the engine.",
        opened.Address,
        opened.ExpiresAt.ToString("u"));

    public static void Handle(EngineUiClosed closed, ILogger logger) => logger.LogInformation(
        "The engine UI gateway was closed.");

    public static void Handle(RecoveryModeChanged changed, ILogger logger) => logger.LogInformation(
        "The recovery mode was set to {Current}; it was {Previous}.",
        changed.Current,
        changed.Previous);

    // In watch mode this line is the whole effect of a diagnosis: what it would call for is said and not done.
    public static void Handle(NetworkDiagnosed diagnosed, ILogger logger) => logger.LogInformation(
        "The network monitor's diagnosis is now {Diagnosis}; it was {Previous}. It would call for {Follows}, which is recorded and not done.",
        diagnosed.Change.Current,
        diagnosed.Change.Previous?.ToString() ?? "nothing yet",
        diagnosed.Change.Follows);
}
