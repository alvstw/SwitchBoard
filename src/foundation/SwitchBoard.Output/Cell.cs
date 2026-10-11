namespace SwitchBoard.Output;

/// <summary>One cell of a listing: its text, and the tone it is shown in.</summary>
public readonly record struct Cell(string Text, Tone Tone)
{
    public static Cell Of(string text, Tone tone = Tone.Plain) => new(text, tone);
}
