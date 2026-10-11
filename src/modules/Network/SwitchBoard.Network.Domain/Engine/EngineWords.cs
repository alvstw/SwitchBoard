namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The engine's own words for one thing it said, as they are shown beside a check. They are told twice: in the
/// engine's own detail, for an administrator, and plainly, for whoever may observe and no more. Told plainly, a
/// rule is its kind and the proxy it names, and an address or a prefix is what it is and never its value.
/// </summary>
/// <remarks>
/// The adapter that read the engine writes both, because only it knows which of the engine's values is an
/// address, a path, or a name. No rule decides by either. A key, a password, and a user name are in neither.
/// </remarks>
public readonly record struct EngineWords
{
    private readonly string? _inDetail;
    private readonly string? _plainly;

    private EngineWords(string inDetail, string plainly)
    {
        _inDetail = inDetail;
        _plainly = plainly;
    }

    /// <summary>The engine said nothing.</summary>
    public static EngineWords None => default;

    /// <summary>The words in the engine's own detail. Empty when it said nothing.</summary>
    public string InDetail => _inDetail ?? string.Empty;

    /// <summary>The words without that detail. Empty when it said nothing.</summary>
    public string Plainly => _plainly ?? string.Empty;

    /// <summary>Words that hold nothing of the engine's own detail, so that both tellings are the same.</summary>
    public static EngineWords ForAll(string words)
    {
        ArgumentNullException.ThrowIfNull(words);
        return new EngineWords(words, words);
    }

    /// <summary>Words that are told differently to an administrator and to whoever may only observe.</summary>
    public static EngineWords Of(string inDetail, string plainly)
    {
        ArgumentNullException.ThrowIfNull(inDetail);
        ArgumentNullException.ThrowIfNull(plainly);
        return new EngineWords(inDetail, plainly);
    }

    /// <summary>The telling for whoever asked: the engine's own detail only where they may see it.</summary>
    public string For(bool withEngineDetail) => withEngineDetail ? InDetail : Plainly;

    // SECURITY INVARIANT: wherever these words are written without saying for whom, a log line or a message of
    // an exception, it is the plain telling that is written.
    public override string ToString() => Plainly;
}
