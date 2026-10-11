using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// How much of the audit trail is kept: what is younger than a period, and no more than a cap, whichever limit
/// is reached first. The oldest entries go first, and nothing else ever goes, so what is left is always the
/// newest run of what was recorded.
/// </summary>
public sealed record AuditRetention
{
    private AuditRetention(TimeSpan period, int cap)
    {
        Period = period;
        Cap = cap;
    }

    /// <summary>What holds when no setting says otherwise: a year, and a hundred thousand entries.</summary>
    public static AuditRetention Default { get; } =
        new(TimeSpan.FromDays(ControlAuditConsts.DefaultRetentionDays), ControlAuditConsts.DefaultCap);

    /// <summary>How long an entry is kept.</summary>
    public TimeSpan Period { get; }

    /// <summary>How many entries are kept at most.</summary>
    public int Cap { get; }

    // SECURITY INVARIANT: the audit trail cannot be made to forget by a setting. The period and the cap each
    // have a floor, and a value below it is refused here, which stops the program that was given it.
    public static Result<AuditRetention, Error> Create(int days, int cap)
    {
        var refused = new List<string>(2);
        if (days is < ControlAuditConsts.LowestRetentionDays or > ControlAuditConsts.HighestRetentionDays)
        {
            refused.Add(
                $"The audit trail keeps an entry for between {ControlAuditConsts.LowestRetentionDays} and {ControlAuditConsts.HighestRetentionDays} days; {days} was given.");
        }

        if (cap is < ControlAuditConsts.LowestCap or > ControlAuditConsts.HighestCap)
        {
            refused.Add(
                $"The audit trail holds between {ControlAuditConsts.LowestCap} and {ControlAuditConsts.HighestCap} entries at most; {cap} was given.");
        }

        return refused.Count == 0
            ? new AuditRetention(TimeSpan.FromDays(days), cap)
            : new InvalidValueError(string.Join(' ', refused));
    }

    /// <summary>
    /// The instant the window begins at. An entry that occurred before it is outside the window. One that
    /// occurred exactly then is inside: in doubt, an entry is kept.
    /// </summary>
    public DateTimeOffset WindowStartsAt(DateTimeOffset now) => now - Period;

    /// <summary>
    /// Decides what goes: the oldest entries beyond the cap, or the oldest entries outside the window, whichever
    /// is more.
    /// </summary>
    /// <param name="extent">How far the trail reaches.</param>
    /// <param name="outsideWindow">
    /// How many of the entries it holds occurred before <see cref="WindowStartsAt"/>, counted from the oldest
    /// and stopping at the first that did not. An entry inside the window is never dropped for its age, so
    /// neither is one recorded after it, whatever instant it bears: a clock that was wrong for one entry
    /// cannot take the entries around it.
    /// </param>
    public AuditTrim Decide(AuditTrailExtent extent, long outsideWindow)
    {
        var held = Math.Max(extent.Held, 0);
        var beyondCap = held - Cap;
        var go = Math.Clamp(Math.Max(beyondCap, outsideWindow), 0, held);
        return new AuditTrim(extent.Dropped, extent.Dropped + go);
    }
}
