
namespace SwitchBoard.Network.Contracts.Routing;

public sealed record ProxyGroupDto(
    string Name,
    ProxyGroupKind Kind,
    bool AcceptsManualSelection,
    string? Selected,
    IReadOnlyList<string> Members);
