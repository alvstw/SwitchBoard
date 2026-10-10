using CSharpFunctionalExtensions;
using SwitchBoard.Application.Contracts.Routing;
using SwitchBoard.Domain.Routing;
using SwitchBoard.Shared.Results;

namespace SwitchBoard.Application.Routing;

public static class ListProxyGroupsHandler
{
    public static Task<Result<IReadOnlyList<ProxyGroupDto>, Error>> Handle(
        ListProxyGroups query,
        IProxyGroupRepository proxyGroups,
        CancellationToken cancellation) =>
        proxyGroups.GetListAsync(cancellation)
            .Map(IReadOnlyList<ProxyGroupDto> (groups) => [.. groups.Select(group => group.ToDto())]);
}
