using SwitchBoard.Domain.Shared.Access;

namespace SwitchBoard.Application.Contracts.Access;

public sealed record AccessTokenDto(
    Guid Id,
    string Name,
    AccessPermissions Permissions,
    AccessTokenStatus Status,
    DateTimeOffset IssuedAt,
    DateTimeOffset? ExpiresAt,
    DateTimeOffset? RevokedAt,
    DateTimeOffset? LastUsedAt);
