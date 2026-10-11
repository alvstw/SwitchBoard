using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Platform.Domain.Audit;

/// <summary>
/// What an actor asked SwitchBoard to change. Text is taken as supplied by the caller, possibly invalid, and is
/// bounded here so a rejected request can still be recorded.
/// </summary>
public sealed record ControlAction
{
    public ControlAction(ControlActionKind kind, string target, string? requestedValue)
    {
        Kind = kind;
        Target = Bound(target, ControlAuditConsts.MaxTargetLength) ?? string.Empty;
        RequestedValue = Bound(requestedValue, ControlAuditConsts.MaxValueLength);
    }

    public ControlActionKind Kind { get; }

    public string Target { get; }

    public string? RequestedValue { get; }

    /// <summary>The value in effect before the action, once it has been observed.</summary>
    public string? PreviousValue { get; private init; }

    public ControlAction WithPreviousValue(string? previousValue) =>
        this with { PreviousValue = Bound(previousValue, ControlAuditConsts.MaxValueLength) };

    /// <summary>
    /// Makes caller-supplied text safe to store in the trail: control characters become spaces, so stored text
    /// cannot forge extra lines when the trail is displayed, and the length is capped.
    /// </summary>
    public static string? Bound(string? text, int maxLength)
    {
        if (text is null)
        {
            return null;
        }

        var cleaned = string.Create(text.Length, text, static (span, source) =>
        {
            for (var index = 0; index < source.Length; index++)
            {
                span[index] = char.IsControl(source[index]) ? ' ' : source[index];
            }
        });

        return cleaned.Length <= maxLength ? cleaned : cleaned[..maxLength];
    }
}
