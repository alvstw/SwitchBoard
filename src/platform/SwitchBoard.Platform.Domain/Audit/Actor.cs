using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>The party that asked for a control action, and how it proved who it is.</summary>
public sealed record Actor
{
    private Actor(ActorKind kind, AccessTokenId? tokenId, string name)
    {
        Kind = kind;
        TokenId = tokenId;
        Name = name;
    }

    public ActorKind Kind { get; }

    /// <summary>The access token that authenticated the request; absent for a local operator.</summary>
    public AccessTokenId? TokenId { get; }

    public string Name { get; }

    public static Result<Actor, Error> ForAccessToken(AccessTokenId tokenId, string? tokenName) =>
        Create(ActorKind.AccessToken, tokenId, tokenName);

    public static Result<Actor, Error> ForLocalOperator(string? accountName) =>
        Create(ActorKind.LocalOperator, null, accountName);

    private static Result<Actor, Error> Create(ActorKind kind, AccessTokenId? tokenId, string? name)
    {
        var trimmed = name?.Trim() ?? string.Empty;
        if (trimmed.Length is 0 or > ControlAuditConsts.MaxActorNameLength || trimmed.Any(char.IsControl))
        {
            return new InvalidValueError(
                $"An actor name must be between 1 and {ControlAuditConsts.MaxActorNameLength} printable characters.");
        }

        return new Actor(kind, tokenId, trimmed);
    }
}
