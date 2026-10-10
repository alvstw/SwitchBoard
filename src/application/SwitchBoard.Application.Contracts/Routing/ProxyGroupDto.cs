using SwitchBoard.Domain.Shared.Routing;

namespace SwitchBoard.Application.Contracts.Routing;

public sealed record ProxyGroupDto(
    string Name,
    ProxyGroupKind Kind,
    bool AcceptsManualSelection,
    string? Selected,
    IReadOnlyList<string> Members);
