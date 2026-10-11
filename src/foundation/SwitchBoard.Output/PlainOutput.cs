namespace SwitchBoard.Output;

/// <summary>
/// Output as plain text: no colour, no line folded, and no character of its own outside ASCII. It is what a
/// program that runs as root writes, and what every other program writes when its output goes to a file or to
/// another program, so that what a script receives is produced by the same code everywhere.
/// </summary>
public sealed class PlainOutput(TextWriter writer) : IOutput
{
    // An outcome's word is given this much room, so that what the checks are about lines up beneath each other.
    private const int WordWidth = 7;

    private static readonly string DetailIndent = new(' ', WordWidth + 3);

    public void Line(string text, Tone tone) => writer.WriteLine(text);

    public void Blank() => writer.WriteLine();

    public void Fields(IReadOnlyList<(string Label, string Value)> fields)
    {
        var width = fields.Count == 0 ? 0 : fields.Max(field => field.Label.Length);
        foreach (var (label, value) in fields)
        {
            writer.WriteLine($"  {label.PadRight(width)}  {value}");
        }
    }

    /// <summary>Written as a Markdown table, which is plain to read and plain to parse.</summary>
    public void Listing(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<Cell>> rows)
    {
        var headings = columns.Select(InOneCell).ToList();
        var body = rows.Select(row => row.Select(cell => InOneCell(cell.Text)).ToList()).ToList();
        var widths = headings
            .Select((heading, index) => Math.Max(3, Math.Max(heading.Length, body.Select(row => index < row.Count ? row[index].Length : 0).DefaultIfEmpty(0).Max())))
            .ToList();

        writer.WriteLine(Row(headings, widths));
        writer.WriteLine(Row(widths.Select(width => new string('-', width)).ToList(), widths));
        foreach (var row in body)
        {
            writer.WriteLine(Row(row, widths));
        }
    }

    public void Outcome(string word, Tone tone, string claim, IReadOnlyList<string> details)
    {
        writer.WriteLine($"  {word.PadRight(WordWidth)} {claim}");
        foreach (var detail in details)
        {
            writer.WriteLine(DetailIndent + detail);
        }
    }

    public void Verbatim(string line) => writer.WriteLine(line);

    private static string Row(IReadOnlyList<string> cells, IReadOnlyList<int> widths) =>
        "| " + string.Join(" | ", widths.Select((width, index) => (index < cells.Count ? cells[index] : string.Empty).PadRight(width))) + " |";

    // A cell stays one cell and one line: a bar in it is escaped, and a line break becomes a space.
    private static string InOneCell(string text) =>
        text.Replace("|", "\\|", StringComparison.Ordinal).Replace("\r\n", " ", StringComparison.Ordinal).Replace('\n', ' ').Replace('\r', ' ');
}
