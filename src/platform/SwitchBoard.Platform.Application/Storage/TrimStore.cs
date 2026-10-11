namespace SwitchBoard.Platform.Application.Storage;

/// <summary>
/// Tells the platform to bring what it keeps in the store within its limits: the audit trail within its window
/// and its cap, and access tokens that have been dead for longer than they are kept, removed. Sent by the
/// store's trimmer, once as the daemon starts and then once a day; no program sends it, and nothing else does.
/// </summary>
/// <remarks>
/// It is maintenance and not a control action, so it is not a control command and leaves no audit entry: a
/// trail that recorded each trim would grow by being trimmed. What a trim removed is in the log, and what the
/// trail has dropped is in the trail's own answer.
/// </remarks>
public sealed record TrimStore;

/// <summary>What one trim removed.</summary>
/// <param name="AuditEntriesDropped">How many of the oldest audit entries were dropped.</param>
/// <param name="AccessTokensRemoved">How many dead access tokens were removed.</param>
/// <param name="JournalCutBack">Whether the store's journal was cut back afterwards. It is not asked for when nothing was removed.</param>
public sealed record StoreTrimSummary(long AuditEntriesDropped, int AccessTokensRemoved, bool JournalCutBack)
{
    /// <summary>A trim that found everything within its limits. It wrote nothing.</summary>
    public static StoreTrimSummary Nothing { get; } = new(0, 0, false);
}
