using System.Diagnostics.CodeAnalysis;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// One thing this Mac was asked, as the adapter read it: the value in the model's words, or that it was not
/// read and why.
/// </summary>
/// <remarks>
/// There is no third state, and no default that stands for an answer: what was not read can never be taken
/// for a value, an empty one least of all.
/// </remarks>
public sealed record Observed<T>
    where T : class
{
    private readonly T? _value;

    private Observed(T? value, RouteNotToldReason? why, string because)
    {
        _value = value;
        Why = why;
        Because = because;
    }

    public bool IsRead => _value is not null;

    /// <summary>Why it was not read. Null exactly when it was read.</summary>
    public RouteNotToldReason? Why { get; }

    /// <summary>Why, in SwitchBoard's words: what was met, and nothing that was read. Empty when it was read.</summary>
    public string Because { get; }

    /// <summary>It was read.</summary>
    public static Observed<T> Of(T value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new Observed<T>(value, null, string.Empty);
    }

    /// <summary>It was not read.</summary>
    public static Observed<T> Not(RouteNotToldReason why, string because) => new(null, why, because);

    /// <summary>The value, when it was read.</summary>
    public bool TryGet([NotNullWhen(true)] out T? value)
    {
        value = _value;
        return value is not null;
    }
}
