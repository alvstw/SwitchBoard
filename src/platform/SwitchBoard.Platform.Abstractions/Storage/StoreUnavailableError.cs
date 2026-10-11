using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Platform.Abstractions.Storage;

/// <summary>
/// The store did not do what it was asked: another program holds it, or its file cannot be used. What was
/// asked was not done. The message is written by the adapter that met the refusal, and holds none of the
/// store's own error text.
/// </summary>
public sealed record StoreUnavailableError(string Message) : UnavailableError(Message);
