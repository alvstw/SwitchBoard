namespace SwitchBoard.Shared.Results;

/// <summary>
/// A well-formed request was refused because the model does not allow it in its current state. Each rule is its
/// own subtype.
/// </summary>
public abstract record BusinessRuleError(string Message) : Error(Message);
