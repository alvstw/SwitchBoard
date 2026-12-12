using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Configuration;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Internal.Routing;

/// <summary>
/// Persistence boundary for <see cref="ProxyGroup"/> aggregates.
/// </summary>
public interface IProxyGroupRepository
{
    ValueTask<Result<ProxyGroup?>> FindByNameAsync(GroupName name, CancellationToken cancellationToken = default);

    ValueTask<Result<IReadOnlyList<ProxyGroup>>> ListAsync(CancellationToken cancellationToken = default);

    ValueTask<UnitResult> SaveAsync(ProxyGroup group, CancellationToken cancellationToken = default);
}
