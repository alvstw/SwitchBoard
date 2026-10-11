using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Domain;
using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// How far the monitor goes when it finds a fault, on this Mac: the recovery mode, and when it was last
/// changed. It is the one place the mode is kept. Where nobody has set it, the policy is
/// <see cref="NeverSet"/>, under which nothing is asked.
/// </summary>
public sealed class RecoveryPolicy : AggregateRoot<RecoveryPolicyId>
{
    // A number that is never a mode, kept where what the store held was not a number at all.
    private const RecoveryMode NotAMode = (RecoveryMode)(-1);

    private RecoveryPolicy()
        : base(RecoveryPolicyId.TheOnly)
    {
    }

    /// <summary>The mode as it is stored. To act on it, read <see cref="Effective"/>.</summary>
    public RecoveryMode Mode { get; private set; } = RecoveryMode.Off;

    /// <summary>When the mode was last changed, or null when nobody has ever set it.</summary>
    public DateTimeOffset? ChangedAt { get; private set; }

    // SECURITY INVARIANT: what is stored is input, not truth. The store is a file, and whoever can write it can
    // put any number where the mode is. A mode that does not exist is no mode: under it nothing is asked and
    // nothing is done, exactly as if nobody had ever switched the monitor on.
    /// <summary>The mode to act on: the stored one when there is such a mode, and otherwise off.</summary>
    public RecoveryMode Effective => Enum.IsDefined(Mode) ? Mode : RecoveryMode.Off;

    /// <summary>The policy where nobody has set anything: off.</summary>
    public static RecoveryPolicy NeverSet() => new();

    /// <summary>
    /// The policy as the store holds it, taken as it is and believed in nothing. The mode is whatever number is
    /// there, a mode or not, or nothing when what is there is not a number: all of that is acted on as off,
    /// and is replaced when a mode is set.
    /// </summary>
    public static RecoveryPolicy Stored(int? mode, DateTimeOffset? changedAt) => new()
    {
        Mode = mode is { } number ? (RecoveryMode)number : NotAMode,
        ChangedAt = changedAt,
    };

    /// <summary>
    /// Sets the mode, and answers with what changed. Setting the mode it already has changes nothing and is
    /// not a failure. A mode that does not exist is refused.
    /// </summary>
    public Result<RecoveryModeChange, Error> Set(RecoveryMode mode, DateTimeOffset at)
    {
        if (!Enum.IsDefined(mode))
        {
            return new InvalidValueError($"There is no recovery mode '{mode}'. The modes are: {string.Join(", ", Enum.GetNames<RecoveryMode>())}.");
        }

        // What is stored can be a number that is no mode. Setting the mode it then acts on changes nothing for
        // anyone, and still writes a mode where that number was.
        var change = new RecoveryModeChange(Effective, mode);
        if (Mode != mode)
        {
            Mode = mode;
            ChangedAt = ToTheMillisecond(at);
        }

        return change;
    }

    // When it was changed is kept to the millisecond and no finer, which is what a store keeps: whoever set the
    // mode is then answered with exactly what the next reading says.
    private static DateTimeOffset ToTheMillisecond(DateTimeOffset at) =>
        new(at.UtcTicks - (at.UtcTicks % TimeSpan.TicksPerMillisecond), TimeSpan.Zero);
}

/// <summary>What setting the recovery mode came to: the mode acted on before, and the mode now.</summary>
public sealed record RecoveryModeChange(RecoveryMode Previous, RecoveryMode Current)
{
    public bool IsNoOp => Previous == Current;

    public RecoveryModeChanged ToEvent(DateTimeOffset occurredAt) => new(Previous, Current, occurredAt);
}
