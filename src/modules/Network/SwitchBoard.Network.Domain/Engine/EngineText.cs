using System.Globalization;
using System.Text;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// Text of the engine's as it is shown to a person, beside a check or in a sentence of SwitchBoard's own. It
/// ends up on a terminal and on a page, so it is held to what text on one line is made of: nothing that ends a
/// line, moves a cursor, hides, or turns text round.
/// </summary>
public static class EngineText
{
    /// <summary>What stands where a character was that is not shown.</summary>
    public const char NotShown = '?';

    /// <summary>What follows text that was cut at its bound.</summary>
    public const string Cut = "...";

    /// <summary>
    /// The text on one line and no longer than its bound, counted as a string counts. It is decided by what a
    /// character is, never by a list of the characters someone thought of: a control character, a line or a
    /// paragraph separator, one that is not shown or that changes the direction of text, one for private use,
    /// one that is not assigned, any space but the ordinary one, and half of a pair of surrogates are each
    /// replaced. A character outside the first plane is kept whole, and is not cut in two at the bound.
    /// </summary>
    public static string OnOneLine(string text, int bound)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bound);

        var kept = text.Length <= bound
            ? text
            : text[..(char.IsHighSurrogate(text[bound - 1]) && char.IsLowSurrogate(text[bound]) ? bound - 1 : bound)];

        var shown = kept;
        foreach (var rune in kept.EnumerateRunes())
        {
            if (!IsShown(rune))
            {
                var cleaned = new StringBuilder(kept.Length);
                foreach (var each in kept.EnumerateRunes())
                {
                    _ = IsShown(each) ? cleaned.Append(each.ToString()) : cleaned.Append(NotShown);
                }

                shown = cleaned.ToString();
                break;
            }
        }

        return kept.Length == text.Length ? shown : shown + Cut;
    }

    // Half of a pair is given as the replacement character when a string is read character by character, so
    // that character is not shown either: it stands for something that was no text.
    private static bool IsShown(Rune rune) => rune != Rune.ReplacementChar && Rune.GetUnicodeCategory(rune) switch
    {
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse
            or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator => false,
        UnicodeCategory.SpaceSeparator => rune.Value == ' ',
        _ => true,
    };
}
