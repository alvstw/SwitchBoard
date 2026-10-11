namespace SwitchBoard.Kernel.Results;

/// <summary>Something the request depends on could not be reached or did not answer usefully.</summary>
public abstract record UnavailableError(string Message) : Error(Message);
