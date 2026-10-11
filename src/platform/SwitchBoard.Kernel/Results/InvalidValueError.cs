namespace SwitchBoard.Kernel.Results;

/// <summary>A supplied value does not satisfy the definition of the value object it was meant to become.</summary>
public sealed record InvalidValueError(string Message) : Error(Message);
