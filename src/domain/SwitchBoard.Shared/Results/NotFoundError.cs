namespace SwitchBoard.Shared.Results;

/// <summary>The aggregate a request refers to does not exist.</summary>
public sealed record NotFoundError(string EntityName, string Key) : Error($"{EntityName} '{Key}' was not found.");
