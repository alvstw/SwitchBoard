namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// What a source of the module says in words, made safe to put in front of a person. A source's words are
/// written by SwitchBoard, with now and then a number or a name this Mac gave, and are still bounded and cleaned
/// here, so that nothing a source says can carry a line break or a control character to a terminal or a page,
/// whoever wrote the source.
/// </summary>
internal static class Words
{
    public static string Clean(string text, int most)
    {
        ArgumentNullException.ThrowIfNull(text);

        var cleaned = string.Create(text.Length, text, static (span, original) =>
        {
            for (var index = 0; index < span.Length; index++)
            {
                span[index] = char.IsControl(original[index]) || char.IsSurrogate(original[index]) ? ' ' : original[index];
            }
        }).Trim();

        // What is cut is trimmed again, so that what is cleaned once is cleaned: cleaning it again changes nothing.
        return cleaned.Length <= most ? cleaned : cleaned[..most].TrimEnd();
    }
}
