namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>This Mac's posture: every protection with its latest reading.</summary>
/// <param name="AsOf">When the readings were last taken together.</param>
/// <param name="Protections">Every protection there is, each exactly once, in the order a person reads them.</param>
public sealed record PostureDto(DateTimeOffset AsOf, IReadOnlyList<ProtectionReadingDto> Protections);

/// <summary>One protection and its latest reading.</summary>
/// <param name="Protection">Which protection, by SwitchBoard's name for it.</param>
/// <param name="Name">That name in words, for a person.</param>
/// <param name="Sense">Which way its switch means, or that it is not a switch.</param>
/// <param name="State">What the reading says: on, off, a version, its members, or that it was not read.</param>
/// <param name="Standing">
/// What that comes to for this Mac. A page colours by this and never by <paramref name="State"/>, and counts
/// what is protected by this and by nothing else: <see cref="ReadingStanding.Unverified"/> is not protected.
/// </param>
/// <param name="Source">Where it was read from: a call's name, or a file's path.</param>
/// <param name="ReadAt">When it was read, or when reading it was last tried.</param>
/// <param name="Detail">
/// A few words on what was found. Of something read on a version of macOS its source was not verified on, they
/// begin by saying so: which macOS it was read on, and which its source was verified on.
/// </param>
/// <param name="NotReadBecause">Why it was not read. Null for every other state.</param>
/// <param name="Version">The version that was read, when the state is <see cref="ReadingState.Version"/>.</param>
/// <param name="Members">How many belong to it, when the state is <see cref="ReadingState.Members"/>.</param>
/// <param name="MemberNames">
/// Who they are. Null unless the state is <see cref="ReadingState.Members"/> and whoever asked may see the
/// names: someone who may only observe is told how many there are, and not who.
/// </param>
/// <param name="Verified">
/// Whether it was read on a version of macOS its source was verified on. False on any other version, where the
/// version could not be told, and for a protection nothing reads. What is false here never stands protected.
/// </param>
/// <param name="VerifiedOn">
/// The versions of macOS its source was verified on, in words to show: "macOS 27.0.1", or "macOS 26.4 to 27.0".
/// Null for a protection nothing reads.
/// </param>
public sealed record ProtectionReadingDto(
    Protection Protection,
    string Name,
    ProtectionSense Sense,
    ReadingState State,
    ReadingStanding Standing,
    string Source,
    DateTimeOffset ReadAt,
    string Detail,
    NotReadReason? NotReadBecause,
    string? Version,
    int? Members,
    IReadOnlyList<string>? MemberNames,
    bool Verified = false,
    string? VerifiedOn = null);
