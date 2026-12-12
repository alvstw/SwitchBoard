namespace SwitchBoard.Machine.MacOS.PropertyLists;

/// <summary>
/// How much of a property list is taken in. A list beyond any of these is refused whole, never cut to fit: a
/// cut list would be read as whatever its first part happens to say.
/// </summary>
/// <param name="MostBytes">The largest input that is handed to the system's library at all.</param>
/// <param name="MostDepth">How deep values may be nested. The outermost value is at depth one.</param>
/// <param name="MostValues">How many values the whole list may hold, every dictionary, array, and leaf counted.</param>
/// <param name="MostContent">How much text and data the whole list may hold: characters of text, keys among them, and bytes of data.</param>
internal sealed record PropertyListLimits(int MostBytes, int MostDepth, int MostValues, int MostContent)
{
    /// <summary>
    /// The limits for a file of this Mac's own. The files read are a few kilobytes, three or four levels deep,
    /// with a few hundred values; these leave room and still bound what a hostile file can cost.
    /// </summary>
    public static PropertyListLimits Default { get; } = new(MostBytes: 1024 * 1024, MostDepth: 32, MostValues: 20_000, MostContent: 4 * 1024 * 1024);
}
