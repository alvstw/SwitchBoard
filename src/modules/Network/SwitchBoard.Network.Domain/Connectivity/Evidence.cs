using System.Collections.Immutable;
using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// One signal as the diagnosis sees it: its reading, for how long its failures have gone on, and whether its last
/// answer was a failure.
/// </summary>
/// <param name="FailingFor">For a signal that is down, from the first of its failures to the latest one heard.</param>
/// <param name="Failing">Whether its last answer that counted was a failure. A signal can be up and failing.</param>
public readonly record struct SignalView(SignalReading Reading, TimeSpan FailingFor, bool Failing = false)
{
    public static SignalView NotAsked { get; } = new(SignalReading.NotAsked, TimeSpan.Zero);

    public bool IsUp => Reading == SignalReading.Up;

    /// <summary>
    /// Up, and its last answer was a success. This is what counts as proof that something works: a signal that
    /// is up and has begun to fail is still called up, and proves nothing any more.
    /// </summary>
    public bool IsSeenUp => IsUp && !Failing;

    /// <summary>Down, whatever answered in its place. Unknown and not asked are never down.</summary>
    public bool IsDown => Reading is SignalReading.Down or SignalReading.Intercepted;

    public bool IsAsked => Reading != SignalReading.NotAsked;

    public bool IsDownFor(TimeSpan atLeast) => IsDown && FailingFor >= atLeast;
}

/// <summary>
/// Everything a diagnosis is made from, and nothing else: the state the broker keeps, whether the monitor is
/// settling, and every signal. It is what is stored beside a diagnosis, so that the diagnosis can be made again
/// from it and explained.
/// </summary>
public sealed class Evidence : IEquatable<Evidence>
{
    /// <summary>Every kind of probe, in the order of their numbers.</summary>
    public static readonly ImmutableArray<ProbeKind> Kinds = [.. Enum.GetValues<ProbeKind>().Order()];

    // One place for each kind of probe, by its number. A kind that was never mentioned is not asked.
    private readonly SignalView[] _signals;

    private Evidence(NetworkState network, bool settling, SignalView[] signals)
    {
        Network = network;
        Settling = settling;
        _signals = signals;
    }

    /// <summary>Nothing is asked and nothing is known.</summary>
    public static Evidence None { get; } = new(NetworkState.NotAsked, settling: false, new SignalView[Kinds.Length]);

    public NetworkState Network { get; }

    public bool Settling { get; }

    /// <summary>Every kind of probe with its signal.</summary>
    public IEnumerable<KeyValuePair<ProbeKind, SignalView>> Signals => Kinds.Select(kind => KeyValuePair.Create(kind, this[kind]));

    public SignalView this[ProbeKind kind] => _signals[Place(kind)];

    public Evidence With(ProbeKind kind, SignalReading reading, TimeSpan failingFor = default, bool failing = false)
    {
        var signals = (SignalView[])_signals.Clone();
        signals[Place(kind)] = new SignalView(reading, failingFor, failing);
        return new Evidence(Network, Settling, signals);
    }

    public Evidence WithNetwork(NetworkState network) => new(network, Settling, _signals);

    public Evidence WhileSettling(bool settling = true) => new(Network, settling, _signals);

    public bool Equals(Evidence? other) =>
        other is not null && Network == other.Network && Settling == other.Settling && _signals.AsSpan().SequenceEqual(other._signals);

    public override bool Equals(object? obj) => Equals(obj as Evidence);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(Network);
        hash.Add(Settling);
        foreach (var signal in _signals)
        {
            hash.Add(signal);
        }

        return hash.ToHashCode();
    }

    private static int Place(ProbeKind kind)
    {
        var place = (int)kind - 1;
        return place >= 0 && place < Kinds.Length
            ? place
            : throw new ArgumentOutOfRangeException(nameof(kind), kind, "This is not a kind of probe.");
    }
}
