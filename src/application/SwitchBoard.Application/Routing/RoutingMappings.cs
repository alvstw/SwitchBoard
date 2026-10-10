using SwitchBoard.Application.Contracts.Routing;
using SwitchBoard.Domain.Routing;

namespace SwitchBoard.Application.Routing;

internal static class RoutingMappings
{
    public static ProxyGroupDto ToDto(this ProxyGroup group) => new(
        group.Name.Value,
        group.Kind,
        group.AcceptsManualSelection,
        group.Selected?.Value,
        [.. group.Members.Select(member => member.Value)]);
}
