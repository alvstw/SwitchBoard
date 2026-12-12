using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Transport;

namespace SwitchBoard.Daemon.Ipc;

// Claim the private directory before runtime reconciliation. Hold it until all handlers and the runtime stop.
internal sealed partial class ControlSocketLease : IDisposable
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const int NoFollowAnywhere = 0x20000000, CloseOnExec = 0x01000000, DirectoryOnly = 0x00100000;
    private const int ExclusiveNonblocking = 2 | 4;
    private const int SocketMode = 0x1b0; // 0660
    private readonly SafeFileHandle _directory;
    internal Socket Listener { get; } = new(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);

    internal ControlSocketLease(DaemonOptions options)
    {
        var path = Path.GetFullPath(options.ControlSocketPath);
        var directory = Path.GetDirectoryName(path)!;
        var sandbox = options.SandboxRoot is not null;
        if (sandbox) Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        _directory = new SafeFileHandle(Open(DaemonOptions.PhysicalPath(directory),
            NoFollowAnywhere | CloseOnExec | DirectoryOnly), ownsHandle: true);
        try
        {
            var uid = ControlPeerAuthenticator.GetEffectiveUid();
            if (_directory.IsInvalid || Lock(_directory, ExclusiveNonblocking) != 0 ||
                Status(directory, out var parent) != 0 || parent.Owner != uid ||
                (parent.Mode & 0xf012) != 0x4000 || !sandbox && ((parent.Mode & 0xfff) != 0x1e8 || !OperatorsGroup(parent.Group)))
                throw new IOException("Unsafe or busy control socket directory.");

            var endpoint = new UnixDomainSocketEndPoint(path);
            if (Status(path, out var previous) == 0)
            {
                if (!previous.IsSocket || previous.Owner != uid || !IsStale(endpoint) ||
                    Status(path, out var current) != 0 || previous.Inode != current.Inode || previous.Device != current.Device)
                    throw new IOException("Refused to replace an existing control socket entry.");
                File.Delete(path);
            }
            else if (Marshal.GetLastPInvokeError() != 2) throw new IOException("Control socket inspection failed.");

            // Darwin inherits the parent directory's group. Refuse a mismatch before listening.
            Listener.Bind(endpoint);
            File.SetUnixFileMode(path, (UnixFileMode)SocketMode);
            if (Status(path, out var bound) != 0 || !bound.IsSocket || bound.Owner != uid ||
                (bound.Mode & 0xfff) != SocketMode || !sandbox && bound.Group != parent.Group)
                throw new IOException("Could not verify control socket ownership and permissions.");
        }
        catch { Dispose(); throw; }
    }

    internal void Listen() => Listener.Listen(IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.DaemonControl));

    private static bool IsStale(UnixDomainSocketEndPoint endpoint)
    {
        using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified) { Blocking = false };
        try { probe.Connect(endpoint); return false; }
        catch (SocketException e) { return e.SocketErrorCode == SocketError.ConnectionRefused; }
    }

    private static bool OperatorsGroup(uint gid)
    {
        var group = GetGroup("_switchboard_ops");
        return group != 0 && gid > 0 && Marshal.ReadInt32(group, 2 * IntPtr.Size) == gid;
    }

    public void Dispose()
    {
        Listener.Dispose(); // Socket owns and unlinks its bound pathname.
        _directory.Dispose();
    }

    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct FileStatus
    {
        [FieldOffset(0)] internal int Device;
        [FieldOffset(4)] internal ushort Mode;
        [FieldOffset(8)] internal ulong Inode;
        [FieldOffset(16)] internal uint Owner;
        [FieldOffset(20)] internal uint Group;
        internal readonly bool IsSocket => (Mode & 0xf000) == 0xc000;
    }

    private static int Status(string path, out FileStatus status) => RuntimeInformation.ProcessArchitecture == Architecture.X64
        ? StatIntel(path, out status) : StatArm(path, out status);

    [LibraryImport(LibSystem, EntryPoint = "lstat", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatArm(string path, out FileStatus status);

    [LibraryImport(LibSystem, EntryPoint = "lstat$INODE64", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int StatIntel(string path, out FileStatus status);

    [LibraryImport(LibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8)]
    private static partial int Open(string path, int flags);

    [LibraryImport(LibSystem, EntryPoint = "flock")]
    private static partial int Lock(SafeFileHandle directory, int operation);

    [LibraryImport(LibSystem, EntryPoint = "getgrnam", StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint GetGroup(string name);
}
