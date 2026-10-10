namespace SwitchBoard.Shared.Results;

/// <summary>
/// A failure the model defines, carried as the error side of a result instead of being thrown. Each kind of
/// failure is its own type, so callers branch on types and never on message text. Messages are authored by
/// SwitchBoard and are safe to show to an authenticated caller and to store in the audit trail.
/// </summary>
public abstract record Error(string Message);
