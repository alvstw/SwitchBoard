namespace SwitchBoard.Platform.Contracts.Access;

public enum AccessPermission
{
    Observe = 1,
    Operate = 2,
    Administer = 3,
}

public enum ActorKind
{
    LocalOperator = 1,
    AccessToken = 2,
    System = 3,
}

public sealed record ActorDto(ActorKind Kind, string Identifier, AccessPermission Permission);

public sealed record AccessTokenDto(
    Guid Id,
    string Label,
    AccessPermission Permission,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ExpiresAtUtc,
    DateTimeOffset? RevokedAtUtc);

public static class AccessLimits
{
    public const int MaxLabelLength = 128;
    public const int TokenHashHexLength = 64;
    public const int MaxActiveTokens = 128;
}
