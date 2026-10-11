using SwitchBoard.Platform.Contracts.Messaging;

namespace SwitchBoard.Machine.Contracts.Posture;

/// <summary>
/// Reads this Mac's posture: every protection with its latest reading, and when they were taken. In a program
/// that reads posture for as long as it runs, the answer is what it last read; in one that runs and ends,
/// posture is read there and then.
/// </summary>
/// <param name="WithMemberNames">
/// Whether the answer may name the accounts that belong to a group, as who administers this Mac. Whoever sends
/// the message says so for whoever asked it, and it is no unless it is said.
/// </param>
public sealed record GetPosture(bool WithMemberNames = false) : IQuery<PostureDto>;
