using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>
/// What this Mac says of its own routes: its route table with the neighbours' entries in it, the lease of its
/// primary link, and the router the system resolved for that link. An adapter to the operating system answers,
/// in the model's values and never in the system's structures. It only reads: it starts no program, sends
/// nothing, and changes no route.
/// </summary>
public interface IRouteSource
{
    /// <summary>What it is, in a few words, for a log line.</summary>
    string Name { get; }

    /// <summary>
    /// The versions of macOS it was verified on. It is asked on every version; what it answers on any other is
    /// marked unverified by whoever asked.
    /// </summary>
    VerifiedVersions VerifiedOn { get; }

    /// <summary>
    /// Reads once. It never throws for what it finds: what cannot be read is said as not read, with the reason,
    /// and never as a table with nothing in it, a lease that carries nothing, or a router that was not resolved.
    /// It asks only this Mac, so it does not wait on anything off it; whoever asks still gives it a deadline.
    /// </summary>
    RouteReading Read();
}
