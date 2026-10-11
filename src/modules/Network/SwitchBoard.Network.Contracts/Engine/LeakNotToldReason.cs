namespace SwitchBoard.Network.Contracts.Engine;

/// <summary>Why the leak audit could not tell something. What could not be told is never counted as in order.</summary>
public enum LeakNotToldReason
{
    /// <summary>The engine's answer does not hold it.</summary>
    NotAnswered = 1,

    /// <summary>The engine answered something SwitchBoard does not understand: a kind, a name, or a shape it does not know.</summary>
    NotUnderstood = 2,

    /// <summary>The engine answered with more than SwitchBoard reads.</summary>
    TooMuch = 3,

    /// <summary>
    /// The engine left it out of its answer. What that means has been verified for some versions of the engine,
    /// and this engine is not one of them.
    /// </summary>
    EngineNotVerified = 4,

    /// <summary>Only the engine's configuration shows it, and SwitchBoard never reads that file.</summary>
    OnlyInConfiguration = 5,

    /// <summary>It does not apply while another finding stands.</summary>
    DoesNotApply = 6,
}
