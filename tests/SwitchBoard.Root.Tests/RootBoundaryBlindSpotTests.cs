using System.Diagnostics;
using System.Net.Sockets;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.Tests;

/// <summary>
/// Verifies live Darwin kernel peer credentials (LOCAL_PEERCRED/LOCAL_PEERPID) and proves
/// every native Darwin/CoreFoundation C struct size, field offset, and constant against the
/// macOS SDK headers on both arm64 and x86_64.
/// </summary>
public sealed class RootBoundaryBlindSpotTests
{
    [Fact]
    public async Task MacPeerAuthenticatorReadsRealKernelUidAndPidAndEnforcesSocketKind()
    {
        using var dir = new RootTestDirectory();
        var sockPath = Path.Combine(dir.Path, "root-daemon.sock");
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(sockPath));
        listener.Listen(2);

        using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        var acceptTask = listener.AcceptAsync();
        await client.ConnectAsync(new UnixDomainSocketEndPoint(sockPath));
        using var accepted = await acceptTask;

        var selfUid = DarwinNative.GetEffectiveUid();
        Assert.NotEqual(0u, selfUid);

        var matching = new MacPeerAuthenticator(selfUid);
        var identity = matching.Authenticate(accepted, IpcSocketKind.RootDaemon);
        Assert.NotNull(identity);
        Assert.Equal(selfUid, identity.Uid);
        Assert.Equal(Environment.ProcessId, identity.Pid);

        // Wrong service UID on RootDaemon must fail closed.
        Assert.Null(new MacPeerAuthenticator(selfUid + 1).Authenticate(accepted, IpcSocketKind.RootDaemon));

        // Disallowed socket kind on Root's authenticator must fail closed.
        Assert.Null(matching.Authenticate(accepted, IpcSocketKind.DaemonControl));

        // Unconnected socket has no kernel peer credentials.
        using var unconnected = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        Assert.Null(matching.Authenticate(unconnected, IpcSocketKind.RootDaemon));
    }

    [Theory]
    [InlineData("arm64-apple-macos15")]
    [InlineData("x86_64-apple-macos15")]
    public void DarwinNativeAbiConstantsAndStructLayoutsMatchMacOsSdkHeaders(string targetTriple)
    {
        var sdkPath = RunProcess("/usr/bin/xcrun", ["--show-sdk-path"], stdin: null).Trim();
        Assert.False(string.IsNullOrWhiteSpace(sdkPath));
        Assert.True(Directory.Exists(sdkPath), $"macOS SDK directory not found: {sdkPath}");

        const string source = """
            #define _DARWIN_USE_64_BIT_INODE 1
            #include <stddef.h>
            #include <stdint.h>
            #include <dirent.h>
            #include <errno.h>
            #include <fcntl.h>
            #include <grp.h>
            #include <ifaddrs.h>
            #include <libproc.h>
            #include <net/if.h>
            #include <net/route.h>
            #include <netinet/in.h>
            #include <pwd.h>
            #include <sys/file.h>
            #include <sys/param.h>
            #include <sys/proc_info.h>
            #include <sys/socket.h>
            #include <sys/stat.h>
            #include <sys/syslog.h>
            #include <sys/ucred.h>
            #include <sys/un.h>
            #include <unistd.h>
            #include <CoreFoundation/CoreFoundation.h>

            // struct stat (64-bit inode layout used by fstat/lstat/fstatat on arm64 and $INODE64 on x86_64)
            _Static_assert(sizeof(struct stat) == 144, "sizeof(struct stat)");
            _Static_assert(offsetof(struct stat, st_dev) == 0, "st_dev");
            _Static_assert(offsetof(struct stat, st_mode) == 4, "st_mode");
            _Static_assert(offsetof(struct stat, st_nlink) == 6, "st_nlink");
            _Static_assert(offsetof(struct stat, st_ino) == 8, "st_ino");
            _Static_assert(offsetof(struct stat, st_uid) == 16, "st_uid");
            _Static_assert(offsetof(struct stat, st_gid) == 20, "st_gid");
            _Static_assert(offsetof(struct stat, st_size) == 96, "st_size");
            _Static_assert(S_IFMT == 0xF000, "S_IFMT");
            _Static_assert(S_IFREG == 0x8000, "S_IFREG");
            _Static_assert(S_IFDIR == 0x4000, "S_IFDIR");
            _Static_assert(S_IFLNK == 0xA000, "S_IFLNK");
            _Static_assert(S_IFSOCK == 0xC000, "S_IFSOCK");
            _Static_assert(S_IWGRP == 0020, "S_IWGRP");
            _Static_assert(S_IWOTH == 0002, "S_IWOTH");
            _Static_assert(S_IXUSR == 0100, "S_IXUSR");
            _Static_assert(S_ISUID == 04000, "S_ISUID");
            _Static_assert(S_ISGID == 02000, "S_ISGID");
            _Static_assert(ENOENT == 2, "ENOENT");
            _Static_assert(EINTR == 4, "EINTR");
            _Static_assert(sizeof(off_t) == 8, "sizeof(off_t)");
            _Static_assert(sizeof(size_t) == 8, "sizeof(size_t)");
            _Static_assert(sizeof(ssize_t) == 8, "sizeof(ssize_t)");

            // open / openat / flock / *at flags
            _Static_assert(O_RDONLY == 0x0, "O_RDONLY");
            _Static_assert(O_NONBLOCK == 0x4, "O_NONBLOCK");
            _Static_assert(O_NOFOLLOW == 0x100, "O_NOFOLLOW");
            _Static_assert(O_DIRECTORY == 0x100000, "O_DIRECTORY");
            _Static_assert(O_CLOEXEC == 0x01000000, "O_CLOEXEC");
            _Static_assert(O_NOFOLLOW_ANY == 0x20000000, "O_NOFOLLOW_ANY");
            _Static_assert(AT_SYMLINK_NOFOLLOW == 0x0020, "AT_SYMLINK_NOFOLLOW");
            _Static_assert(AT_REMOVEDIR == 0x80, "AT_REMOVEDIR");
            _Static_assert(F_GETPATH == 50, "F_GETPATH");
            _Static_assert(MAXPATHLEN == 1024, "MAXPATHLEN");
            _Static_assert((LOCK_EX | LOCK_NB) == (2 | 4), "LOCK_EX | LOCK_NB");

            // struct dirent (64-bit inode layout used by fdopendir/readdir on arm64 and $INODE64 on x86_64)
            _Static_assert(offsetof(struct dirent, d_namlen) == 18, "d_namlen");
            _Static_assert(sizeof(((struct dirent *)0)->d_namlen) == 2, "sizeof(d_namlen)");
            _Static_assert(offsetof(struct dirent, d_type) == 20, "d_type");
            _Static_assert(offsetof(struct dirent, d_name) == 21, "d_name");

            // LOCAL_PEERCRED / LOCAL_PEERPID / struct xucred / struct group
            _Static_assert(SOL_LOCAL == 0, "SOL_LOCAL");
            _Static_assert(LOCAL_PEERCRED == 0x001, "LOCAL_PEERCRED");
            _Static_assert(LOCAL_PEERPID == 0x002, "LOCAL_PEERPID");
            _Static_assert(sizeof(struct xucred) == 76, "sizeof(struct xucred)");
            _Static_assert(offsetof(struct xucred, cr_version) == 0, "cr_version");
            _Static_assert(offsetof(struct xucred, cr_uid) == 4, "cr_uid");
            _Static_assert(XUCRED_VERSION == 0, "XUCRED_VERSION");
            _Static_assert(offsetof(struct group, gr_gid) == 2 * sizeof(void *), "gr_gid");
            _Static_assert(offsetof(struct passwd, pw_name) == 0, "pw_name");
            _Static_assert(offsetof(struct passwd, pw_uid) == 2 * sizeof(void *), "pw_uid");

            // sockaddr_in / sockaddr_in6 / launchd listener checks
            _Static_assert(sizeof(struct sockaddr_in) == 16, "sizeof(sockaddr_in)");
            _Static_assert(sizeof(struct sockaddr_in6) == 28, "sizeof(sockaddr_in6)");
            _Static_assert(AF_INET == 2, "AF_INET");
            _Static_assert(AF_INET6 == 30, "AF_INET6");
            _Static_assert(SOL_SOCKET == 0xffff, "SOL_SOCKET");
            _Static_assert(SO_TYPE == 0x1008, "SO_TYPE");
            _Static_assert(LOG_ERR == 3, "LOG_ERR");
            _Static_assert(LOG_DAEMON == (3 << 3), "LOG_DAEMON");

            // Routing & interface enumeration (PfRouteTable, MacRouteTableReader, MacNetworkAdapter)
            _Static_assert(sizeof(struct rt_msghdr) == 92, "sizeof(rt_msghdr)");
            _Static_assert(RTF_UP == 0x1, "RTF_UP");
            _Static_assert(RTF_HOST == 0x4, "RTF_HOST");
            _Static_assert(RTF_REJECT == 0x8, "RTF_REJECT");
            _Static_assert(RTF_BLACKHOLE == 0x1000, "RTF_BLACKHOLE");
            _Static_assert(RTF_IFSCOPE == 0x1000000, "RTF_IFSCOPE");
            _Static_assert(IFF_UP == 0x1, "IFF_UP");
            _Static_assert(offsetof(struct ifaddrs, ifa_next) == 0, "ifa_next");
            _Static_assert(offsetof(struct ifaddrs, ifa_name) == 8, "ifa_name");
            _Static_assert(offsetof(struct ifaddrs, ifa_flags) == 16, "ifa_flags");
            _Static_assert(offsetof(struct ifaddrs, ifa_addr) == 24, "ifa_addr");

            // libproc socket listener verification (MacNetworkAdapter.VerifyEngineProxyListenersCore)
            _Static_assert(PROC_PIDLISTFDS == 1, "PROC_PIDLISTFDS");
            _Static_assert(PROC_PIDFDSOCKETINFO == 3, "PROC_PIDFDSOCKETINFO");
            _Static_assert(PROX_FDTYPE_SOCKET == 2, "PROX_FDTYPE_SOCKET");
            _Static_assert(sizeof(struct proc_fdinfo) == 8, "sizeof(proc_fdinfo)");
            _Static_assert(offsetof(struct proc_fdinfo, proc_fd) == 0, "proc_fd");
            _Static_assert(offsetof(struct proc_fdinfo, proc_fdtype) == 4, "proc_fdtype");
            _Static_assert(sizeof(struct socket_fdinfo) == 792, "sizeof(socket_fdinfo)");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_type) == 176, "soi_type");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_family) == 184, "soi_family");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_kind) == 256, "soi_kind");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport) == 268, "insi_lport");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag) == 288, "insi_vflag");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_6) == 312, "ina_6");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4) == 324, "i46a_addr4");
            _Static_assert(offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_state) == 344, "tcpsi_state");
            _Static_assert(SOCK_STREAM == 1, "SOCK_STREAM");
            _Static_assert(SOCKINFO_TCP == 2, "SOCKINFO_TCP");
            _Static_assert(TSI_S_LISTEN == 1, "TSI_S_LISTEN");
            _Static_assert(INI_IPV4 == 1, "INI_IPV4");
            _Static_assert(INI_IPV6 == 2, "INI_IPV6");

            // CoreFoundation property list reader (PropertyListReader)
            _Static_assert(sizeof(CFIndex) == 8, "sizeof(CFIndex)");
            _Static_assert(sizeof(CFTypeID) == 8, "sizeof(CFTypeID)");
            _Static_assert(sizeof(CFOptionFlags) == 8, "sizeof(CFOptionFlags)");
            _Static_assert(sizeof(Boolean) == 1, "sizeof(Boolean)");
            _Static_assert(sizeof(UniChar) == 2, "sizeof(UniChar)");
            _Static_assert(sizeof(CFRange) == 16, "sizeof(CFRange)");
            _Static_assert(kCFPropertyListImmutable == 0, "kCFPropertyListImmutable");
            _Static_assert(kCFPropertyListXMLFormat_v1_0 == 100, "kCFPropertyListXMLFormat_v1_0");
            _Static_assert(kCFPropertyListBinaryFormat_v1_0 == 200, "kCFPropertyListBinaryFormat_v1_0");
            _Static_assert(kCFNumberSInt64Type == 4, "kCFNumberSInt64Type");
            _Static_assert(kCFNumberFloat64Type == 6, "kCFNumberFloat64Type");
            """;

        RunProcess("/usr/bin/clang",
            ["-fsyntax-only", "-std=c11", "-Werror", "-x", "c", "-", "-isysroot", sdkPath, "-target", targetTriple],
            source);
    }

    private static string RunProcess(string fileName, string[] args, string? stdin)
    {
        var start = new ProcessStartInfo(fileName)
        {
            RedirectStandardInput = stdin is not null,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {fileName}.");
        if (stdin is not null)
        {
            process.StandardInput.Write(stdin);
            process.StandardInput.Close();
        }

        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        Assert.True(process.WaitForExit(15_000), $"{fileName} timed out.");
        Assert.True(process.ExitCode == 0, $"{fileName} failed (exit {process.ExitCode}): {stderr}");
        return stdout;
    }
}
