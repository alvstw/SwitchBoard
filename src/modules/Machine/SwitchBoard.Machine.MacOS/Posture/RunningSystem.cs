using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// The macOS this Mac runs, asked of the kernel as one of its named values. The kernel is asked, and not the
/// runtime, because the kernel answers every program alike: what macOS tells a program through its libraries
/// can depend on which release the program was built for.
/// </summary>
/// <remarks>
/// <para>
/// What is asked for is the version, 27.0.1, and not the build. Two builds of macOS that share a version are
/// one version to everything that goes by this, and the build is not asked for anywhere.
/// </para>
/// <para>
/// Verified on macOS 27.0.1, as a standard account in a login session: the value is there and is the version
/// the Mac's own tool gives. It is asked once: the system a program runs on does not change under it.
/// </para>
/// </remarks>
internal sealed class RunningSystem(KernelValueCall ask) : IRunningSystem
{
    internal const string ValueName = "kern.osproductversion";

    /// <summary>The longest answer taken. A version is a few characters.</summary>
    internal const int MostBytes = 32;

    private readonly Lazy<Maybe<MacOSVersion>> _version = new(() => Ask(ask));

    public Maybe<MacOSVersion> Version() => _version.Value;

    // What the kernel says of itself is input all the same: bounded, and a version only when it is written as one.
    // A macOS that does not have the call has told no version, as one whose call failed has not: what is then
    // read of this Mac is unverified, and nothing that asks has an exception to deal with.
    private static Maybe<MacOSVersion> Ask(KernelValueCall ask)
    {
        SystemAnswer<byte[]> answer;
        try
        {
            answer = ask(ValueName, MostBytes);
        }
        catch (Exception notThere) when (SourceReadings.IsACallThatIsNotThere(notThere))
        {
            return Maybe<MacOSVersion>.None;
        }

        if (answer.Failed)
        {
            return Maybe<MacOSVersion>.None;
        }

        var ends = Array.IndexOf(answer.Value, (byte)0);
        var text = Encoding.ASCII.GetString(answer.Value, 0, ends < 0 ? answer.Value.Length : ends);
        return MacOSVersion.Create(text).TryGetValue(out var version) ? version : Maybe<MacOSVersion>.None;
    }
}
