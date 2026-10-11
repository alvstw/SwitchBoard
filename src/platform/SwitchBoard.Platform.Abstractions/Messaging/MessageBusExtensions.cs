using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Messaging;
using Wolverine;

namespace SwitchBoard.Platform.Abstractions.Messaging;

public static class MessageBusExtensions
{
    /// <summary>
    /// Sends a request through the bus and waits for its answer. This is the one way hosts reach the
    /// application: the response type comes from the request itself, so a mismatch does not compile.
    /// </summary>
    public static Task<Result<TResponse, Error>> RequestAsync<TResponse>(
        this IMessageBus bus,
        IRequest<TResponse> request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(bus);
        ArgumentNullException.ThrowIfNull(request);

        return bus.InvokeAsync<Result<TResponse, Error>>(request, cancellationToken);
    }
}
