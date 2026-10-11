using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Internal.Posture;

/// <summary>The macOS this Mac runs, asked of macOS itself.</summary>
public interface IRunningSystem
{
    /// <summary>
    /// The version of macOS that is running, or nothing when macOS did not say or what it said is no version.
    /// It does not change while a program runs.
    /// </summary>
    Maybe<MacOSVersion> Version();
}
