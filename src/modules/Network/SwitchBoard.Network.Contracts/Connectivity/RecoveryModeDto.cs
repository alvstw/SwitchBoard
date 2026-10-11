namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>The recovery mode as it is stored.</summary>
/// <param name="Mode">How far the monitor goes. Off until someone sets it.</param>
/// <param name="ChangedAt">When it was last changed, or null when nobody has ever set it.</param>
public sealed record RecoveryModeDto(RecoveryMode Mode, DateTimeOffset? ChangedAt);
