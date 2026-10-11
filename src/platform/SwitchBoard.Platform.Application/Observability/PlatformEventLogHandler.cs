using Microsoft.Extensions.Logging;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Application.Observability;

/// <summary>
/// Subscribes to the platform's domain events and writes them to the operational log, so changes to access
/// are visible where the daemon's output is collected, independently of the audit store. Events carry no
/// secrets, so they are logged as they are.
/// </summary>
public static class PlatformEventLogHandler
{
    public static void Handle(AccessTokenIssued issued, ILogger logger) => logger.LogInformation(
        "Access token {TokenId} ({Name}) was issued with {Permissions}; it expires {ExpiresAt}.",
        issued.TokenId.ToString("N"),
        issued.Name,
        issued.Permissions,
        issued.ExpiresAt?.ToString("u") ?? "never");

    public static void Handle(AccessTokenRevoked revoked, ILogger logger) => logger.LogInformation(
        "Access token {TokenId} ({Name}) was revoked.",
        revoked.TokenId.ToString("N"),
        revoked.Name);
}
