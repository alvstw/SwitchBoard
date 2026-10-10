using SwitchBoard.Domain.Shared.Audit;

namespace SwitchBoard.Application.Contracts.Audit;

/// <summary>The party a host has already authenticated and on whose behalf it calls the application.</summary>
public sealed record ActorDto(ActorKind Kind, Guid? TokenId, string Name);
