using System.Diagnostics.CodeAnalysis;
using SwitchBoard.Network.Contracts.Engine;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// One thing the engine was asked about itself, as the adapter read it: the value in the model's words, with
/// the engine's own words for it beside it, or that it could not be told and why.
/// </summary>
/// <remarks>
/// There is no third state, and no default that stands for an answer: what was not told can never be read as a
/// value. The engine's words are carried so that a person can be shown them. No rule decides by them.
/// </remarks>
public sealed record Told<T>
{
    private readonly T? _value;

    private Told(bool isTold, T? value, EngineWords engineSays, LeakNotToldReason? why)
    {
        IsTold = isTold;
        _value = value;
        EngineSays = engineSays;
        Why = why;
    }

    public bool IsTold { get; }

    /// <summary>The engine's own words: the value it gave, or what it gave in place of one. None when it said nothing.</summary>
    public EngineWords EngineSays { get; }

    /// <summary>Why it could not be told. Null exactly when it was told.</summary>
    public LeakNotToldReason? Why { get; }

    /// <summary>The engine said it.</summary>
    public static Told<T> Of(T value, EngineWords engineSays) => new(true, value, engineSays, null);

    /// <summary>It could not be told.</summary>
    public static Told<T> Not(LeakNotToldReason why, EngineWords engineSays = default) => new(false, default, engineSays, why);

    /// <summary>The value, when it was told.</summary>
    public bool TryGet([MaybeNullWhen(false)] out T value)
    {
        value = _value;
        return IsTold;
    }

    /// <summary>Whether it was told, and is this value.</summary>
    public bool Is(T value) => IsTold && EqualityComparer<T>.Default.Equals(_value, value);
}
