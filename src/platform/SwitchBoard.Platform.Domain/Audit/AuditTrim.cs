namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// What a trim was decided to be, said as how many entries will have been dropped in all once it is done.
/// Said that way it names the same entries however often it is carried out, and whatever was recorded after it
/// was decided.
/// </summary>
/// <param name="DroppedBefore">How many entries the trail had dropped when the trim was decided.</param>
/// <param name="DroppedAfter">How many it will have dropped once the trim is done.</param>
public readonly record struct AuditTrim(long DroppedBefore, long DroppedAfter)
{
    /// <summary>How many of the oldest entries go.</summary>
    public long Count => DroppedAfter - DroppedBefore;
}
