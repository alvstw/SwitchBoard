namespace SwitchBoard.Application.Contracts.Messaging;

/// <summary>
/// A message a host sends through the bus and that is answered with a <typeparamref name="TResponse"/> or an
/// error. Tying the response type to the message keeps dispatch strongly typed.
/// </summary>
public interface IRequest<TResponse>;

/// <summary>A request that only reads. Handling it changes nothing an observer could notice.</summary>
public interface IQuery<TResponse> : IRequest<TResponse>;

/// <summary>A request that asks for a change.</summary>
public interface ICommand<TResponse> : IRequest<TResponse>;
