using Spectre.Console;
using SwitchBoard.Output;

namespace SwitchBoard.Cli;

/// <summary>
/// Output on a terminal: colour and ruled tables. It is the only code that names the terminal library, and it
/// keeps the promises of <see cref="IOutput"/>: text is data and is shown as it is, and a value to copy is
/// written exactly.
/// </summary>
internal sealed class SpectreOutput(TextWriter writer) : IOutput
{
    private const int WordWidth = 7;

    private readonly IAnsiConsole _console = AnsiConsole.Create(new AnsiConsoleSettings
    {
        Out = new AnsiConsoleOutput(writer),
        Ansi = AnsiSupport.Yes,
        ColorSystem = ColorSystemSupport.Standard,
        Interactive = InteractionSupport.No,
    });

    public void Line(string text, Tone tone) => _console.MarkupLine(Styled(text, tone));

    public void Blank() => _console.WriteLine();

    public void Fields(IReadOnlyList<(string Label, string Value)> fields)
    {
        var grid = new Grid().AddColumn(new GridColumn().PadLeft(2).PadRight(2)).AddColumn();
        foreach (var (label, value) in fields)
        {
            grid.AddRow(Markup.Escape(label), Markup.Escape(value));
        }

        _console.Write(grid);
    }

    public void Listing(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<Cell>> rows)
    {
        var table = new Table().Border(TableBorder.Simple);
        foreach (var column in columns)
        {
            table.AddColumn(Markup.Escape(column));
        }

        foreach (var row in rows)
        {
            table.AddRow(row.Select(cell => Styled(cell.Text, cell.Tone)).ToArray());
        }

        _console.Write(table);
    }

    public void Outcome(string word, Tone tone, string claim, IReadOnlyList<string> details)
    {
        _console.MarkupLine($"  {Styled(word.PadRight(WordWidth), tone)} {Markup.Escape(claim)}");
        foreach (var detail in details)
        {
            _console.MarkupLine(new string(' ', WordWidth + 3) + Markup.Escape(detail));
        }
    }

    public void Verbatim(string line) => _console.Profile.Out.Writer.WriteLine(line);

    private static string Styled(string text, Tone tone) => tone switch
    {
        Tone.Good => $"[green]{Markup.Escape(text)}[/]",
        Tone.Caution => $"[yellow]{Markup.Escape(text)}[/]",
        Tone.Bad => $"[red]{Markup.Escape(text)}[/]",
        _ => Markup.Escape(text),
    };
}
