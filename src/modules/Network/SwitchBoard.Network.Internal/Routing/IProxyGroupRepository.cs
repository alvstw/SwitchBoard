using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Internal.Routing;

/// <summary>
/// Access to proxy groups. The engine is their system of record, so implementations translate to and from the
/// engine rather than a database, and every operation can fail because the engine is unavailable.
/// </summary>
public interface IProxyGroupRepository
{
    /// <summary>Returns every group in the order the engine's configuration declares them.</summary>
    Task<Result<IReadOnlyList<ProxyGroup>, Error>> GetListAsync(CancellationToken cancellationToken);

    /// <summary>Returns one group, or a <see cref="NotFoundError"/> when the engine does not list it.</summary>
    Task<Result<ProxyGroup, Error>> GetAsync(ProxyName name, CancellationToken cancellationToken);

    /// <summary>Makes the engine adopt a selection produced by <see cref="ProxyGroup.Select"/>.</summary>
    Task<UnitResult<Error>> ApplyAsync(SelectionChange change, CancellationToken cancellationToken);
}
