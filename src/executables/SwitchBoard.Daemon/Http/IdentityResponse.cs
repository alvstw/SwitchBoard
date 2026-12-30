using System.Text.Json.Serialization;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Http;

internal sealed record IdentityResponse(
    ActorDto Actor,
    string AuthKind,
    AccessPermission Permission,
    IReadOnlyList<string> Capabilities,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CsrfToken,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] DateTimeOffset? ExpiresAtUtc)
{
    private static readonly IReadOnlyList<string> Observe =
    [
        "network.status.read", "network.routing.read", "network.config.read_summary", "network.assets.read",
        "network.recovery.read", "network.guard.read_summary", "network.routes.read_summary",
        "network.leak_audit.run_summary", "machine.posture.read", "platform.audit.read_summary",
        "platform.transitions.read_summary", "platform.events.stream", "platform.update.read", "platform.preferences.read",
    ];

    private static readonly IReadOnlyList<string> Operate =
    [
        .. Observe,
        "network.engine.control", "network.routing.select", "network.routing.delay", "network.guard.unseal",
        "machine.posture.scan",
    ];

    private static readonly IReadOnlyList<string> Administer =
    [
        .. Operate,
        "network.routing.read_detail", "network.routing.trace", "network.config.read_detail",
        "network.config.validate", "network.config.write", "network.config.rollback", "network.config.export",
        "network.config.import",
        "network.assets.manage", "network.recovery.write", "network.guard.read_detail", "network.routes.read_detail",
        "network.leak_audit.read_detail", "machine.posture.read_admin_names", "machine.tampering.read",
        "machine.tampering.scan", "platform.audit.read_detail", "platform.audit.verify",
        "platform.transitions.read_detail", "platform.tokens.list", "platform.tokens.revoke",
        "platform.update.check", "platform.preferences.write",
    ];

    // SECURITY INVARIANT: INV-AUTH-SEPARATION
    // Authentication controls the transport fields only. The same permission grants the same actions.
    internal static IdentityResponse From(Caller caller) => new(caller.Actor,
        caller.Session is null ? "BearerToken" : "BrowserSession", caller.Actor.Permission,
        caller.Actor.Permission switch
        {
            AccessPermission.Observe => Observe,
            AccessPermission.Operate => Operate,
            AccessPermission.Administer => Administer,
            _ => [],
        }, caller.Session?.CsrfToken, caller.Session?.ExpiresAtUtc);

    public override string ToString() => "IdentityResponse([REDACTED])";
}
