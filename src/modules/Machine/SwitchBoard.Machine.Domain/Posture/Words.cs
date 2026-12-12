namespace SwitchBoard.Machine.Domain.Posture;

/// <summary>
/// Cleans and bounds text reported by macOS sources so it cannot carry line breaks or control characters.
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

        return cleaned.Length <= most ? cleaned : cleaned[..most];
    }
}
