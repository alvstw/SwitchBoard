namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>
/// The leak audit: where the engine, as it is running now, lets traffic leave another way than the rules say, or
/// lets something reach this Mac. Every check is in exactly one of the three lists, so that what could not be
/// looked at is never read as all clear.
/// </summary>
/// <param name="EngineVersion">The engine's version as it names it, or <c>unknown</c>.</param>
/// <param name="Findings">What was found, what is a leak or an exposure now first.</param>
/// <param name="InOrder">What was looked at and found in order.</param>
/// <param name="CannotBeTold">What could not be told, each with why.</param>
public sealed record LeakAuditDto(
    string EngineVersion,
    IReadOnlyList<LeakFindingDto> Findings,
    IReadOnlyList<LeakCheckInOrderDto> InOrder,
    IReadOnlyList<LeakCheckNotToldDto> CannotBeTold);

/// <param name="Kind">What it is, by SwitchBoard's name for it.</param>
/// <param name="Check">The check that found it.</param>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
/// <param name="EngineSays">
/// The engine's own values that it was seen in, in the engine's words. Shown, never acted on. What a rule
/// matches, and an address or a prefix of the engine's settings, are in it only for a caller that administers:
/// anyone else is shown a rule by its kind and the proxy it names, and an address by what it is.
/// </param>
/// <param name="Means">What it means for the person.</param>
public sealed record LeakFindingDto(
    LeakFindingKind Kind,
    LeakCheck Check,
    LeakSeverity Severity,
    string Seen,
    string EngineSays,
    string Means);

/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
/// <param name="EngineSays">The engine's own values that it was seen in.</param>
public sealed record LeakCheckInOrderDto(LeakCheck Check, string Seen, string EngineSays);

/// <param name="Because">Why it could not be told, in SwitchBoard's words.</param>
/// <param name="EngineSays">What the engine did say about it, when it said anything.</param>
public sealed record LeakCheckNotToldDto(LeakCheck Check, LeakNotToldReason Reason, string Because, string EngineSays);
