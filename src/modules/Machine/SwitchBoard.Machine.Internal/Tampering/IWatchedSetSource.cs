using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Internal.Tampering;

/// <summary>
/// The source of one watched set: one call into macOS, or a few files of its own, and the members it finds. It
/// only reads. It starts no program to do it, follows no link, takes in no more than a bounded amount, sends
/// nothing anywhere, and keeps of a file what it is and never what it holds.
/// </summary>
public interface IWatchedSetSource
{
    /// <summary>What it is, in a few words, for a log line.</summary>
    string Name { get; }

    /// <summary>The set it reads. A reading comes back for it, every time, and for no other.</summary>
    WatchedSet Set { get; }

    /// <summary>Where it reads the set from: a call's name, or a folder's path.</summary>
    string Source { get; }

    /// <summary>
    /// The versions of macOS it was verified on. It is asked on every version. What it reads on any other, or
    /// where the version cannot be told, is marked unverified and never stands as approved.
    /// </summary>
    VerifiedVersions VerifiedOn { get; }

    /// <summary>
    /// Reads once. It never throws for what it finds: a set that cannot be read is answered as not read, and why,
    /// and that holds for a call or a library this macOS no longer has. Whoever asks gives it a deadline, and says
    /// of the reading where it was taken.
    /// </summary>
    /// <param name="at">The instant the reading is of.</param>
    SetReading Read(DateTimeOffset at);
}
