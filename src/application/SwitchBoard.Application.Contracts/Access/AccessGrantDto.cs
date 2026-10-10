using SwitchBoard.Domain.Shared.Access;

namespace SwitchBoard.Application.Contracts.Access;

/// <summary>What a successfully authenticated bearer token entitles its holder to.</summary>
public sealed record AccessGrantDto(Guid TokenId, string Name, AccessPermissions Permissions);
