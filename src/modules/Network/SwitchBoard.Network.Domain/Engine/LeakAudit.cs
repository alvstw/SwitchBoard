using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The leak audit: what each check found in the engine as it is running now. A check ends in exactly one of
/// three ways, a finding, in order, or not told, and every check there is ends in one, so an audit never reads
/// as all clear where it could not look. It advises. Nothing is changed by it or because of it.
/// </summary>
/// <param name="EngineVersion">The engine's version as it names it, or <c>unknown</c>.</param>
/// <param name="Outcomes">One for each check, in the order of <see cref="LeakRules.Checks"/>.</param>
public sealed record LeakAudit(string EngineVersion, IReadOnlyList<LeakCheckOutcome> Outcomes)
{
    /// <summary>What was found: what is a leak or an exposure now first, and then in the order of the checks.</summary>
    public IEnumerable<LeakFinding> Findings => Outcomes.OfType<LeakFinding>().OrderBy(finding => finding.Severity);

    /// <summary>What was looked at and found in order.</summary>
    public IEnumerable<LeakCheckInOrder> InOrder => Outcomes.OfType<LeakCheckInOrder>();

    /// <summary>What could not be told.</summary>
    public IEnumerable<LeakCheckNotTold> CannotBeTold => Outcomes.OfType<LeakCheckNotTold>();
}

/// <summary>How one check ended.</summary>
/// <param name="EngineSays">The engine's own values behind it, in the engine's words. None when it said nothing.</param>
public abstract record LeakCheckOutcome(LeakCheck Check, EngineWords EngineSays);

/// <summary>
/// One thing about the running engine that lets traffic leave another way than the rules say, or lets something
/// reach this Mac through the engine.
/// </summary>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
/// <param name="Means">What it means for the person.</param>
public sealed record LeakFinding(
    LeakCheck Check,
    LeakFindingKind Kind,
    LeakSeverity Severity,
    string Seen,
    EngineWords EngineSays,
    string Means) : LeakCheckOutcome(Check, EngineSays);

/// <summary>The check looked, and found what it looks at in order.</summary>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
public sealed record LeakCheckInOrder(LeakCheck Check, string Seen, EngineWords EngineSays) : LeakCheckOutcome(Check, EngineSays);

/// <summary>The check could not tell. This is never the same as in order.</summary>
/// <param name="Because">Why, in SwitchBoard's words.</param>
public sealed record LeakCheckNotTold(LeakCheck Check, LeakNotToldReason Reason, string Because, EngineWords EngineSays)
    : LeakCheckOutcome(Check, EngineSays);
