namespace SwitchBoard.Output;

/// <summary>
/// What a program shows, said by its shape and not by its look. Every program of SwitchBoard writes through
/// this, whether it runs as root or not: a caller says what something is, a line, labelled values, a listing,
/// the outcome of a check, a value to copy; the implementation decides how it appears.
/// </summary>
/// <remarks>
/// Text passed here is data. No implementation may read it as styling, and none may leave part of it out.
/// </remarks>
public interface IOutput
{
    /// <summary>A line of text.</summary>
    void Line(string text, Tone tone);

    /// <summary>An empty line.</summary>
    void Blank();

    /// <summary>Labelled values, one to a line, with the labels in a column.</summary>
    void Fields(IReadOnlyList<(string Label, string Value)> fields);

    /// <summary>Rows under headings.</summary>
    void Listing(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<Cell>> rows);

    /// <summary>
    /// The outcome of one check or one step: a short word for how it went, what it was about, and anything that
    /// explains it.
    /// </summary>
    void Outcome(string word, Tone tone, string claim, IReadOnlyList<string> details);

    /// <summary>
    /// A line written exactly as it is, alone: no styling, no folding, nothing added. For a value someone copies
    /// by hand or a program reads, such as a token or a path.
    /// </summary>
    void Verbatim(string line);
}

/// <summary>The same calls in the forms they are usually written in.</summary>
public static class OutputExtensions
{
    public static void Line(this IOutput output, string text) => output.Line(text, Tone.Plain);

    public static void Success(this IOutput output, string text) => output.Line(text, Tone.Good);

    public static void Warning(this IOutput output, string text) => output.Line(text, Tone.Caution);

    public static void Error(this IOutput output, string text) => output.Line(text, Tone.Bad);

    public static void Fields(this IOutput output, params (string Label, string Value)[] fields) => output.Fields(fields);

    public static void Outcome(this IOutput output, string word, Tone tone, string claim, params string[] details) =>
        output.Outcome(word, tone, claim, details);
}
