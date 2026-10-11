using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Network.Application.Routing;

public static class ListProxyGroupsHandler
{
    public static Task<Result<IReadOnlyList<ProxyGroupDto>, Error>> Handle(
        ListProxyGroups query,
        IProxyGroupRepository proxyGroups,
        CancellationToken cancellation) =>
        proxyGroups.GetListAsync(cancellation)
            .Map(IReadOnlyList<ProxyGroupDto> (groups) => [.. groups.Select(group => group.ToDto())]);
}
