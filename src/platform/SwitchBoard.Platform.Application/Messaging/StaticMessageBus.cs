using SwitchBoard.Kernel;
using SwitchBoard.Platform.Abstractions;
using SwitchBoard.Platform.Application.Audit;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Platform.Application.Messaging;

public sealed class StaticMessageBus : IMessageBus
{
    private readonly Dictionary<Type, object> _requests = [];
    private readonly Dictionary<Type, List<Func<DomainEvent, CancellationToken, ValueTask>>> _events = [];
    private readonly AuditRecorder _audit;
    private readonly IEventStreamHub _stream;

    private StaticMessageBus(AuditRecorder audit, IEventStreamHub stream)
    {
        _audit = audit;
        _stream = stream;
    }

    public ValueTask<TResult> SendAsync<TResult>(IRequest<TResult> request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (!_requests.TryGetValue(request.GetType(), out var handler) ||
            handler is not Func<IRequest<TResult>, CancellationToken, ValueTask<TResult>> dispatch)
        {
            throw new InvalidOperationException("No handler is registered for this request.");
        }

        return dispatch(request, cancellationToken);
    }

    public async ValueTask PublishAsync(DomainEvent domainEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(domainEvent);
        if (_events.TryGetValue(domainEvent.GetType(), out var handlers))
        {
            foreach (var handler in handlers)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await handler(domainEvent, cancellationToken);
            }
        }
    }

    private async ValueTask<TResult> DispatchAuditedAsync<TRequest, TResult>(
        TRequest request, IAuditedCommand command, CancellationToken cancellationToken,
        Func<TRequest, CancellationToken, ValueTask<TResult>> handler,
        Func<TResult, Error?> failure, Func<TResult, object?> outcome, Func<Error, TResult> refuse)
    {
        TResult result;
        try
        {
            result = await handler(request, cancellationToken);
        }
        catch
        {
            await RecordAsync(command, new InternalError("Control action interrupted."), null);
            throw;
        }

        // SECURITY INVARIANT: PRES-AUDIT-CHAIN
        // A disconnect after a handler's commit cannot cancel its audit or expose an unaudited answer.
        var err = failure(result);
        var recorded = await RecordAsync(command, err, err is null ? outcome(result) : null);
        return recorded ? result : refuse(new UnavailableError("The control action could not be audited. Check its state before retrying."));
    }

    private async ValueTask<bool> RecordAsync(IAuditedCommand command, Error? failure, object? outcome)
    {
        var recorded = await _audit.RecordAsync(command, failure, outcome, CancellationToken.None);
        var status = failure is null ? "succeeded" : "failed";
        var warning = recorded.IsFailure ? " Local audit write failed."
            : !recorded.Value ? " Root audit anchor was not advanced." : string.Empty;
        _stream.Publish(new DaemonStreamEvent("ControlAction", AccessPermission.Observe,
            _audit.Clock.GetUtcNow(), $"{command.ActionKind} {status}.{warning}"));
        return recorded.IsSuccess;
    }

    public sealed class Builder(AuditRecorder audit, IEventStreamHub stream)
    {
        internal StaticMessageBus Bus { get; } = new(audit, stream);
        internal AuditRecorder Recorder => Bus._audit;
        internal IEventStreamHub Stream => Bus._stream;
        private bool _built;

        /// <summary>Register a plain request or a command answering with UnitResult.</summary>
        public Builder RegisterHandler<TRequest, TResult>(Func<TRequest, CancellationToken, ValueTask<TResult>> handler)
            where TRequest : IRequest<TResult>
        {
            ArgumentNullException.ThrowIfNull(handler);
            if (handler is Func<TRequest, CancellationToken, ValueTask<UnitResult>> unitHandler)
            {
                return Add<TRequest, UnitResult>((request, token) => request is IAuditedCommand command
                    ? Bus.DispatchAuditedAsync((TRequest)request, command, token, unitHandler,
                        static answer => answer.IsSuccess ? null : answer.Error ?? MissingError(),
                        static _ => null, UnitResult.Failure)
                    : unitHandler((TRequest)request, token));
            }

            return Add<TRequest, TResult>((request, token) => request is IAuditedCommand
                ? throw new InvalidOperationException("Register audited Result<T> handlers using the payload type T.")
                : handler((TRequest)request, token));
        }

        /// <summary>Register a Result&lt;TValue&gt; handler using its payload type, preserving typed failures.</summary>
        public Builder RegisterHandler<TRequest, TValue>(Func<TRequest, CancellationToken, ValueTask<Result<TValue>>> handler)
            where TRequest : IRequest<Result<TValue>>
        {
            ArgumentNullException.ThrowIfNull(handler);
            return Add<TRequest, Result<TValue>>((request, token) => request is IAuditedCommand command
                ? Bus.DispatchAuditedAsync((TRequest)request, command, token, handler,
                    static answer => answer.IsSuccess ? null : answer.Error ?? MissingError(),
                    static answer => answer.IsSuccess ? answer.Value : null, Result.Failure<TValue>)
                : handler((TRequest)request, token));
        }

        private static InternalError MissingError() => new("A failed handler returned no error.");

        private Builder Add<TRequest, TResult>(Func<IRequest<TResult>, CancellationToken, ValueTask<TResult>> dispatch)
        {
            EnsureMutable();
            if (!Bus._requests.TryAdd(typeof(TRequest), dispatch))
            {
                throw new InvalidOperationException("A handler is already registered for this request.");
            }

            return this;
        }

        public Builder RegisterEventHandler<TEvent>(Func<TEvent, CancellationToken, ValueTask> handler)
            where TEvent : DomainEvent
        {
            ArgumentNullException.ThrowIfNull(handler);
            EnsureMutable();
            if (!Bus._events.TryGetValue(typeof(TEvent), out var handlers))
            {
                handlers = [];
                Bus._events.Add(typeof(TEvent), handlers);
            }

            handlers.Add((domainEvent, token) => handler((TEvent)domainEvent, token));
            return this;
        }

        public StaticMessageBus Build()
        {
            _built = true;
            return Bus;
        }

        private void EnsureMutable()
        {
            if (_built)
            {
                throw new InvalidOperationException("Registration is closed after building the message bus.");
            }
        }
    }
}
