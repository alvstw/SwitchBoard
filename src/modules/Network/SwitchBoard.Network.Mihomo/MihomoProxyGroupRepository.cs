using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Routing;
using SwitchBoard.Network.Internal.Routing;

namespace SwitchBoard.Network.Mihomo;

internal sealed class MihomoProxyGroupRepository(MihomoApiClient api) : IProxyGroupRepository
{
    public Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken) =>
        api.GetProxiesAsync(cancellationToken).Map(MihomoTranslator.ToProxyGroups);

    public Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken) =>
        GetListAsync(cancellationToken).Bind(groups => Maybe
            .From(groups.FirstOrDefault(group => group.Name == name))
            .ToResult<ProxyGroup, Error>(new NotFoundError("Proxy group", name.Value)));

    public Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(change);

        return api.SelectProxyAsync(change.Group.Value, change.Current.Value, cancellationToken)
            .Bind(adopted => adopted
                ? UnitResult.Success<Error>()
                : UnitResult.Failure<Error>(new ProxySelectionRefusedError(change.Group, change.Current)));
    }
}
