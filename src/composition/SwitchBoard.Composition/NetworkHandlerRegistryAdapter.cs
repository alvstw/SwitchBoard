using SwitchBoard.Kernel;
using SwitchBoard.Network.Application.Engine;
using SwitchBoard.Platform.Application.Messaging;

namespace SwitchBoard.Composition;

internal sealed class NetworkHandlerRegistryAdapter(StaticMessageBus.Builder builder) : INetworkHandlerRegistry
{
    public void Register<TRequest, TValue>(Func<TRequest, CancellationToken, ValueTask<Result<TValue>>> handler)
        where TRequest : IRequest<Result<TValue>> =>
        builder.RegisterHandler<TRequest, TValue>(handler);

    public void Register<TRequest>(Func<TRequest, CancellationToken, ValueTask<UnitResult>> handler)
        where TRequest : IRequest<UnitResult> =>
        builder.RegisterHandler<TRequest, UnitResult>(handler);
}
