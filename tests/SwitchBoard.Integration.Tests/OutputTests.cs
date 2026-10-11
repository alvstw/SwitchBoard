using SwitchBoard.Cli;
using SwitchBoard.Output;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Every program shows what it shows through one interface. These tests hold both of its implementations, the
/// plain one that root programs and pipes get and the terminal's, to what people and scripts rely on: text is
/// data and is shown whole, a value to copy is written exactly, and plain output is plain.
/// </summary>
public sealed class OutputTests
{
    private const char Escape = (char)27;

    private static readonly string NewLine = Environment.NewLine;

    private static string Shown(bool terminal, Action<IOutput> show)
    {
        using var writer = new StringWriter();
        show(terminal ? new SpectreOutput(writer) : new PlainOutput(writer));
        return writer.ToString();
    }

    private static void Everything(IOutput output)
    {
        output.Success("Issued access token 'dashboard'.");
        output.Fields(("Id", "0123"), ("Permissions", "Observe, Control"));
        output.Blank();
        output.Warning("Shown once.");
        output.Error("Not found.");
        output.Line("A plain line.");
        output.Outcome("ok", Tone.Good, "the daemon answers");
        output.Outcome("BLOCKED", Tone.Bad, "the release is what its manifest says", "one file differs");
        output.Listing(
            ["Id", "Status", "Name"],
            [[Cell.Of("0123"), Cell.Of("Active", Tone.Good), Cell.Of("dashboard")], [Cell.Of("4567"), Cell.Of("Revoked", Tone.Bad), Cell.Of("old")]]);
    }

    [Fact]
    public void Plain_output_is_exactly_this()
    {
        var expected = string.Join(NewLine,
            "Issued access token 'dashboard'.",
            "  Id           0123",
            "  Permissions  Observe, Control",
            "",
            "Shown once.",
            "Not found.",
            "A plain line.",
            "  ok      the daemon answers",
            "  BLOCKED the release is what its manifest says",
            "          one file differs",
            "| Id   | Status  | Name      |",
            "| ---- | ------- | --------- |",
            "| 0123 | Active  | dashboard |",
            "| 4567 | Revoked | old       |",
            "");

        Assert.Equal(expected, Shown(terminal: false, Everything));
    }

    [Fact]
    public void Plain_output_has_no_colour_and_no_character_of_its_own_outside_ASCII()
    {
        var shown = Shown(terminal: false, Everything);

        Assert.DoesNotContain(Escape, shown);
        Assert.All(shown, character => Assert.True(character <= 127, $"'{character}' is not ASCII."));
    }

    [Fact]
    public void A_terminal_gets_colour_and_the_same_words()
    {
        var shown = Shown(terminal: true, Everything);

        Assert.Contains(Escape, shown);
        Assert.All(
            new[] { "Issued access token 'dashboard'.", "Shown once.", "Not found.", "A plain line.", "the daemon answers", "BLOCKED", "one file differs", "Active", "Revoked", "dashboard" },
            words => Assert.Contains(words, shown, StringComparison.Ordinal));
    }

    // SECURITY INVARIANT: a token is copied by hand and read by programs. It is written exactly as issued, alone
    // on its line, on a terminal as much as anywhere: nothing styles it, folds it, or reads it as styling.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_value_to_copy_is_written_exactly_and_alone_on_its_line(bool terminal)
    {
        var value = "sb_0123456789abcdef0123456789abcdef_" + new string('A', 600) + "[red]_[/]";

        var shown = Shown(terminal, output =>
        {
            output.Success("Before.");
            output.Verbatim(value);
            output.Warning("After.");
        });

        Assert.Contains(value, shown.Split('\n', StringSplitOptions.TrimEntries));
    }

    [Fact]
    public void Plain_output_folds_nothing()
    {
        var name = string.Join(' ', Enumerable.Repeat("a long name", 60));

        var shown = Shown(terminal: false, output =>
        {
            output.Line($"Access token '{name}' is revoked.");
            output.Fields(("Name", name));
            output.Outcome("ok", Tone.Good, name, name);
            output.Listing(["Name", "Status"], [[Cell.Of(name), Cell.Of("Active", Tone.Good)]]);
        });

        Assert.Equal(5, shown.Split('\n').Count(line => line.Contains(name, StringComparison.Ordinal)));
    }

    // Names and messages come from data. Whatever they contain is shown, not obeyed as styling.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Text_that_looks_like_styling_is_shown_as_it_is(bool terminal)
    {
        // Short enough that a terminal of 80 columns folds nothing: this is about styling, not about width.
        const string name = "[red]x[/] [link=a]y[/] [[";

        var shown = Shown(terminal, output =>
        {
            output.Line(name);
            output.Success(name);
            output.Fields((name, name));
            output.Outcome(name, Tone.Bad, name, name);
            output.Listing([name], [[Cell.Of(name, Tone.Bad)]]);
        });

        Assert.Equal(9, shown.Split(name).Length - 1);
    }

    // A listing is read by programs as well. Whatever a cell holds, it stays one cell on one line.
    [Fact]
    public void A_bar_or_a_line_break_in_a_cell_cannot_make_a_second_cell_or_a_second_row()
    {
        var shown = Shown(terminal: false, output => output.Listing(["Name"], [[Cell.Of("a|b\nc\r\nd")]]));

        Assert.Equal(["| Name     |", "| -------- |", "| a\\|b c d |", ""], shown.Split(NewLine));
    }

    [Fact]
    public void A_listing_with_no_rows_or_with_a_short_row_is_still_a_table()
    {
        var shown = Shown(terminal: false, output =>
        {
            output.Listing(["Id", "Name"], []);
            output.Listing(["Id", "Name"], [[Cell.Of("1")]]);
            output.Fields();
        });

        Assert.Equal(["| Id  | Name |", "| --- | ---- |", "| Id  | Name |", "| --- | ---- |", "| 1   |      |", ""], shown.Split(NewLine));
    }

    [Fact]
    public void An_outcome_whose_word_is_long_still_keeps_it_apart_from_what_it_is_about()
    {
        var shown = Shown(terminal: false, output => output.Outcome("UNREACHABLE", Tone.Bad, "the engine"));

        Assert.Equal("  UNREACHABLE the engine" + NewLine, shown);
    }
}
