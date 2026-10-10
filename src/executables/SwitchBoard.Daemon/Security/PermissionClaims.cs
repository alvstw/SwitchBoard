using System.Security.Claims;
using SwitchBoard.Domain.Shared.Access;

namespace SwitchBoard.Daemon.Security;

/// <summary>Carries a token's permissions as claims. Claim values are the enum's own names, never separate strings.</summary>
internal static class PermissionClaims
{
    public const string Type = "permissions";

    private static readonly AccessPermissions[] Single =
        [AccessPermissions.Observe, AccessPermissions.Control, AccessPermissions.Administer];

    /// <summary>The claim value an endpoint demands for one permission.</summary>
    public static string For(AccessPermissions permission) => Single.Contains(permission)
        ? permission.ToString()
        : throw new ArgumentOutOfRangeException(nameof(permission), permission, "Exactly one permission is required.");

    public static IEnumerable<Claim> From(AccessPermissions granted) => Single
        .Where(permission => granted.HasFlag(permission))
        .Select(permission => new Claim(Type, For(permission)));
}
