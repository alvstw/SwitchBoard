using Microsoft.Extensions.Logging;
using SwitchBoard.Domain.Access;
using SwitchBoard.Domain.Engine;
using SwitchBoard.Domain.Routing;

namespace SwitchBoard.Application.Observability;

/// <summary>
/// Subscribes to domain events and writes them to the operational log, so changes to routing and to access
/// are visible where the daemon's output is collected, independently of the audit store. Events carry no
/// secrets, so they are logged as they are.
/// </summary>
public static class DomainEventLogHandler
{
    public static void Handle(ProxySelected selected, ILogger logger) => logger.LogInformation(
        "Proxy group {Group} now uses {Current}; it used {Previous}.",
        selected.Group,
        selected.Current,
        selected.Previous ?? "nothing");

    public static void Handle(AccessTokenIssued issued, ILogger logger) => logger.LogInformation(
        "Access token {TokenId} ({Name}) was issued with {Permissions}; it expires {ExpiresAt}.",
        issued.TokenId.ToString("N"),
        issued.Name,
        issued.Permissions,
        issued.ExpiresAt?.ToString("u") ?? "never");

    public static void Handle(EngineUiOpened opened, ILogger logger) => logger.LogWarning(
        "The engine UI gateway is open at {Address} until {ExpiresAt}. Its holder can steer the engine.",
        opened.Address,
        opened.ExpiresAt.ToString("u"));

    public static void Handle(EngineUiClosed closed, ILogger logger) => logger.LogInformation(
        "The engine UI gateway was closed.");

    public static void Handle(AccessTokenRevoked revoked, ILogger logger) => logger.LogInformation(
        "Access token {TokenId} ({Name}) was revoked.",
        revoked.TokenId.ToString("N"),
        revoked.Name);
}
