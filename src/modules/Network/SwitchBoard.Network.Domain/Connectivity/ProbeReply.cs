namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What came of asking a probe once. Besides an answer there are two ways of having none, and they are not the
/// same: the probe could not ask, which counts as nothing and lets the signal grow old; or its question does not
/// apply now, which takes the signal out of the diagnosis.
/// </summary>
public readonly record struct ProbeReply
{
    private ProbeReply(ProbeAnswer? answer, bool applies)
    {
        Answer = answer;
        Applies = applies;
    }

    public static ProbeReply Yes { get; } = new(ProbeAnswer.Yes, applies: true);

    public static ProbeReply No { get; } = new(ProbeAnswer.No, applies: true);

    /// <summary>Something answered, and it was not what was asked for.</summary>
    public static ProbeReply Other { get; } = new(ProbeAnswer.Other, applies: true);

    /// <summary>
    /// The probe could not put its question: what it asks through did not answer. It says nothing about what it
    /// asks about. A probe that asks the engine to test an exit has learned nothing about the exit when the
    /// engine itself is silent.
    /// </summary>
    public static ProbeReply CouldNotAsk { get; } = new(answer: null, applies: true);

    /// <summary>The question does not apply now: a tunnel that is switched off, an exit that may not be probed.</summary>
    public static ProbeReply DoesNotApply { get; } = new(answer: null, applies: false);

    public ProbeAnswer? Answer { get; }

    public bool Applies { get; }

    public static ProbeReply From(bool answered) => answered ? Yes : No;
}
