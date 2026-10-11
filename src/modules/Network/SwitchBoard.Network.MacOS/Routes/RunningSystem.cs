using System.Text;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS.Routes;

/// <summary>
/// The macOS this Mac runs, asked of the kernel as one of its named values. The kernel is asked, and not the
/// runtime, because the kernel answers every program alike: what macOS tells a program through its libraries
/// can depend on which release the program was built for.
/// </summary>
/// <remarks>
/// Verified on macOS 27.0.1, as a standard account in a login session: the value is there and is the version
/// the Mac's own tool gives. It is asked once: the system a program runs on does not change under it.
/// </remarks>
internal sealed class RunningSystem(KernelValueCall ask) : IRunningSystem
{
    internal const string ValueName = "kern.osproductversion";

    /// <summary>The longest answer taken. A version is a few characters.</summary>
    internal const int MostBytes = 32;

    private readonly Lazy<MacOSVersion?> _version = new(() => Ask(ask));

    public MacOSVersion? Version() => _version.Value;

    // What the kernel says of itself is input all the same: bounded, and a version only when it is written as one.
    // A kernel that cannot be asked at all, because the call is not there, has not said: that is a version
    // that could not be told, and never a failure of whoever asked.
    private static MacOSVersion? Ask(KernelValueCall ask)
    {
        SystemAnswer<byte[]> answer;
        try
        {
            answer = ask(ValueName, MostBytes);
        }
        catch (Exception)
        {
            return null;
        }

        if (answer.Failed)
        {
            return null;
        }

        var ends = Array.IndexOf(answer.Value, (byte)0);
        var text = Encoding.ASCII.GetString(answer.Value, 0, ends < 0 ? answer.Value.Length : ends);
        return MacOSVersion.TryCreate(text, out var version) ? version : null;
    }
}
