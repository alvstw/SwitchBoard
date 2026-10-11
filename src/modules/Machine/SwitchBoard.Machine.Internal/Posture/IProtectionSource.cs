using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Internal.Posture;

/// <summary>
/// One source of posture: one call into macOS, or one file of its own, and the protections it answers for. It
/// only reads. It starts no program to do it, follows no link, takes in no more than a bounded amount, and
/// sends nothing anywhere. That is what lets it be asked on a version of macOS nobody has looked at it on: the
/// worst it can then do is read wrongly, and what it reads there is marked unverified.
/// </summary>
public interface IProtectionSource
{
    /// <summary>What it is, in a few words, for a log line.</summary>
    string Name { get; }

    /// <summary>
    /// The protections it answers for, each with where it reads it from. A reading comes back for every one of
    /// them, every time, and for no other.
    /// </summary>
    IReadOnlyList<SourcedProtection> Answers { get; }

    /// <summary>
    /// The versions of macOS it was verified on. It is asked on every version. What it reads on one of these is
    /// verified, and what it reads on any other, or where the version cannot be told, is marked unverified and
    /// never stands protected: these decide the mark, and not whether it is asked.
    /// </summary>
    VerifiedVersions VerifiedOn { get; }

    /// <summary>
    /// Reads once, on whichever macOS this is: one it was verified on, or one nobody has looked at it on. It
    /// never throws for what it finds: a source that cannot be read answers with readings that say so, and why,
    /// and that holds for a call or a library this macOS no longer has. It asks only this Mac, so it does not
    /// wait on anything off it; whoever asks still gives it a deadline, and says of each reading where it was
    /// taken.
    /// </summary>
    /// <param name="at">The instant the readings are of.</param>
    IReadOnlyList<Reading> Read(DateTimeOffset at);
}

/// <summary>A protection, and where its source reads it from: a call's name, or a file's path.</summary>
public sealed record SourcedProtection(Protection Protection, string Source);
