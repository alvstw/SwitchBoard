using System.Runtime.InteropServices;

namespace SwitchBoard.Transport;

/// <summary>What launchd answered a program that asked for the sockets its job declares.</summary>
public enum LaunchdSocketsAnswer
{
    /// <summary>launchd did not start this program. It is run from source, in a test, or on another system.</summary>
    NotStartedByLaunchd = 0,

    /// <summary>launchd holds sockets by that name, and they are handed over.</summary>
    Handed = 1,

    /// <summary>launchd started this program and has nothing for it by that name, or would not hand it over.</summary>
    Refused = 2,
}

/// <summary>Sockets that launchd made and keeps for a job, taken over by the program the job runs.</summary>
/// <param name="Answer">What launchd said.</param>
/// <param name="Handles">The listening sockets, when they were handed over.</param>
/// <param name="Error">The system's number for a refusal, and zero otherwise.</param>
public sealed record LaunchdSocketSet(LaunchdSocketsAnswer Answer, IReadOnlyList<int> Handles, int Error);

/// <summary>
/// The way a program takes the listening sockets launchd holds for it. While a job is loaded nothing else can
/// bind its port, whatever its program is doing, so a port is never free for another process to take.
/// </summary>
public static partial class LaunchdSockets
{
    private const int NoSuchProcess = 3;

    // SECURITY INVARIANT: a program that launchd started with sockets declared never binds a port for itself.
    // Whoever calls this decides by the answer: handed, it listens on what it was handed; not started by
    // launchd, it may bind its own; refused, it stops and says so. Which it is comes from launchd's own answer
    // and never from a setting, so that no configuration can turn a managed program into one that binds.
    /// <summary>Asks launchd for the sockets declared under a name in this program's job.</summary>
    public static LaunchdSocketSet Take(string name)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var error = Activate(name, out var handles, out var count);
        if (error == NoSuchProcess)
        {
            return new LaunchdSocketSet(LaunchdSocketsAnswer.NotStartedByLaunchd, [], 0);
        }

        if (error != 0)
        {
            return new LaunchdSocketSet(LaunchdSocketsAnswer.Refused, [], error);
        }

        try
        {
            var taken = new int[checked((int)count)];
            Marshal.Copy(handles, taken, 0, taken.Length);
            return taken.Length == 0
                ? new LaunchdSocketSet(LaunchdSocketsAnswer.Refused, [], 0)
                : new LaunchdSocketSet(LaunchdSocketsAnswer.Handed, taken, 0);
        }
        finally
        {
            Free(handles);
        }
    }

    [LibraryImport(SystemLibrary.Path, EntryPoint = "launch_activate_socket", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Activate(string name, out nint handles, out nuint count);

    [LibraryImport(SystemLibrary.Path, EntryPoint = "free")]
    private static partial void Free(nint memory);
}
