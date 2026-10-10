using SwitchBoard.Application.Contracts.Access;
using SwitchBoard.Domain.Access;

namespace SwitchBoard.Application.Access;

internal static class AccessMappings
{
    public static AccessTokenDto ToDto(this AccessToken token, DateTimeOffset now) => new(
        token.Id.Value,
        token.Name.Value,
        token.Permissions,
        token.StatusAt(now),
        token.IssuedAt,
        token.ExpiresAt,
        token.RevokedAt,
        token.LastUsedAt);
}
