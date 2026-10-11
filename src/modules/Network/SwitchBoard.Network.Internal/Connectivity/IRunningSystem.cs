using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Internal.Connectivity;

/// <summary>The macOS this Mac runs, asked of macOS itself.</summary>
public interface IRunningSystem
{
    /// <summary>
    /// The version of macOS that is running, or null when macOS did not say or what it said is no version.
    /// It does not change while a program runs.
    /// </summary>
    MacOSVersion? Version();
}
