using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Application.Routing;

internal static class RoutingMappings
{
    public static ProxyGroupDto ToDto(this ProxyGroup group) => new(
        group.Name.Value,
        group.Kind,
        group.AcceptsManualSelection,
        group.Selected?.Value,
        [.. group.Members.Select(member => member.Value)]);
}
