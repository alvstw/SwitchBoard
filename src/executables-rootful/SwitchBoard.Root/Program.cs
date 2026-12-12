using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Root.Coordinator;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.Runtime;
using SwitchBoard.Transport;

namespace SwitchBoard.Root;

internal static partial class Program
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    [LibraryImport(LibSystem, EntryPoint = "geteuid")]
    private static partial uint GetEffectiveUid();

    [LibraryImport(LibSystem, EntryPoint = "getpwnam", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint GetUser(string name);

    [LibraryImport(LibSystem, EntryPoint = "getgrnam", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint GetGroup(string name);

    [LibraryImport(LibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "flock")]
    private static partial int LockDirectory(int fd, int operation);

    // SECURITY INVARIANT: INV-FSM-TOTAL
    // Claim ownership before crash recovery. A second supervisor must never undo another writer's pending revision
    // or restore its proxy journal when the second bind fails.
    private static SafeFileHandle ClaimRuntime(RootLayout layout)
    {
        const int noFollowAnywhere = 0x20000000, closeOnExec = 0x01000000, directoryOnly = 0x00100000;
        const int exclusiveNonblocking = 2 | 4;
        var fd = Open(RootLayout.PhysicalPath(layout.RunEngineDir), noFollowAnywhere | closeOnExec | directoryOnly);
        var handle = new SafeFileHandle(fd, ownsHandle: true);
        if (handle.IsInvalid || LockDirectory(fd, exclusiveNonblocking) != 0)
        {
            handle.Dispose();
            throw new IOException("Cannot claim the private engine directory.");
        }

        return handle;
    }

    // Darwin's passwd and group both begin with name, password and a 32-bit identity.
    private static uint Identity(nint entry)
    {
        if (entry == 0 || Marshal.ReadInt32(entry, 2 * IntPtr.Size) is not > 0)
        {
            throw new IOException("Required service identity unavailable.");
        }

        return (uint)Marshal.ReadInt32(entry, 2 * IntPtr.Size);
    }

    // SECURITY INVARIANT: INV-ROOT-PEERCRED
    // Only the actual unprivileged rehearsal owner may reach either private sandbox endpoint.
    private sealed class SandboxPeer(uint uid) : IPeerAuthenticator
    {
        private readonly MacPeerAuthenticator _credentials = new(uid);
        public PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind) =>
            _credentials.Authenticate(socket, IpcSocketKind.RootDaemon);
    }

    public static async Task<int> Main(string[] args)
    {
        if (args is ["--help"])
        {
            Console.WriteLine("switchboard-root [--sandbox-root DIR] | --help | --version");
            return 0;
        }

        if (args is ["--version"])
        {
            Console.WriteLine(typeof(Program).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);
            return 0;
        }

        if (args.Length != 0 && (args is not ["--sandbox-root", var directory] || string.IsNullOrWhiteSpace(directory)))
        {
            Console.Error.WriteLine("Invalid arguments. Run switchboard-root --help.");
            return 2;
        }

        try
        {
            var layout = new RootLayout(args.Length == 0 ? null : args[1]);
            var uid = GetEffectiveUid();
            if (layout.IsSandbox == (uid == 0))
            {
                Console.Error.WriteLine("Run installed service as root and sandbox rehearsals without elevation.");
                return 1;
            }

            await RunAsync(layout, uid, TimeProvider.System);
            return 0;
        }
        catch (Exception)
        {
            Console.Error.WriteLine("Supervisor startup or shutdown failed. Check service identities, private state and socket directories.");
            return 1;
        }
    }

    private static async Task RunAsync(RootLayout layout, uint uid, TimeProvider clock)
    {
        using var stop = new CancellationTokenSource();
        using var interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, Shutdown);
        using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Shutdown);
        uint? daemonGroup = null, operatorGroup = null;
        IPeerAuthenticator peers;
        if (!layout.IsSandbox)
        {
            uid = Identity(GetUser("_switchboard"));
            daemonGroup = Identity(GetGroup("_switchboard"));
            operatorGroup = Identity(GetGroup("_switchboard_ops"));
            peers = new MacPeerAuthenticator(uid);
        }
        else
        {
            peers = new SandboxPeer(uid);
        }

        var files = new RootFilesystem(layout.RootPrefix, daemonGroup ?? 0);
        if (layout.IsSandbox)
        {
            files.EnsureDirectory(layout.RunRootDaemonDir);
            files.EnsureDirectory(layout.RunRootLocalDir);
            files.EnsureDirectory(layout.RunEngineDir);
            Environment.CurrentDirectory = layout.BaseDir;
        }

        using var ownership = ClaimRuntime(layout);
        using var runtime = new MacRootRuntimeServices(layout, files, clock);
        await using var coordinator = new RootSupervisorCoordinator(layout, files, runtime, clock, serviceUid: uid);
        var daemon = new BoundedUdsServer(layout.DaemonSocketPath, IpcSocketKind.RootDaemon, peers,
            coordinator.HandleRequestAsync, daemonGroup, layout.RootPrefix);
        var local = new BoundedUdsServer(layout.LocalSocketPath, IpcSocketKind.RootLocal, peers,
            coordinator.HandleRequestAsync, operatorGroup, layout.RootPrefix);
        var daemonTask = daemon.RunAsync(stop.Token);
        var localTask = local.RunAsync(stop.Token);
        await Task.WhenAny(daemonTask, localTask);
        stop.Cancel();
        await Task.WhenAll(daemonTask, localTask);

        void Shutdown(PosixSignalContext signal)
        {
            signal.Cancel = true;
            stop.Cancel();
        }
    }
}
