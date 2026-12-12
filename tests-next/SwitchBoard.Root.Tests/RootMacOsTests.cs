using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using SwitchBoard.Kernel;
using SwitchBoard.Root.MacOS.Ipc;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Routing;
using SwitchBoard.Transport;

namespace SwitchBoard.Root.Tests;

public sealed class RootMacOsTests
{
    [Fact]
    public void GuardAndEnginePrefixesAreCanonicalNonZeroNetworks()
    {
        string[] guard =
        [
            "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5",
            "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1",
            "2000::/3", "fc00::/7",
        ];
        string[] engine =
        [
            "1.0.0.0/9", "1.128.0.0/9", "2.0.0.0/8", "3.0.0.0/8",
            "4.0.0.0/7", "6.0.0.0/7", "8.0.0.0/6", "12.0.0.0/6",
            "16.0.0.0/5", "24.0.0.0/5", "32.0.0.0/4", "48.0.0.0/4",
            "64.0.0.0/3", "96.0.0.0/3", "128.0.0.0/2", "192.0.0.0/2",
            "2000::/4", "3000::/4", "fc00::/8", "fd00::/8",
        ];

        foreach (var cidr in guard.Concat(engine))
        {
            var prefix = RoutePrefix.Create(cidr).Value;
            Assert.Equal(cidr, prefix.Cidr);
            Assert.True(prefix.ValidateNonZeroRoute().IsSuccess, cidr);
        }
    }

    [Theory]
    [InlineData("0.0.0.0/0")]
    [InlineData("0.0.0.0/1")]
    [InlineData("0.0.0.0/8")]
    [InlineData("::/0")]
    [InlineData("::/1")]
    public void ZeroBasedPrefixesCannotBeSerializedAsTunnelRoutes(string cidr)
    {
        var prefix = RoutePrefix.Create(cidr).Value;
        Assert.IsType<SecurityViolationError>(prefix.ValidateNonZeroRoute().Error);
        Assert.Throws<ArgumentException>(() => PfRouteMessageBuilder.Build(prefix, 1, 1, 1));
    }

    [Theory]
    [InlineData("")]
    [InlineData("1.0.0.0")]
    [InlineData("1.0.0.0/")]
    [InlineData("1.0.0.0/08")]
    [InlineData("1.0.0.0/33")]
    [InlineData("2000::/129")]
    [InlineData("2000::/-1")]
    [InlineData("1.0.0.0/8/8")]
    [InlineData("198.51.100.1/24")]
    [InlineData("2001:db8::1/64")]
    [InlineData("::ffff:198.51.100.1/128")]
    [InlineData("fe80::%3/64")]
    [InlineData("1.0/8")]
    [InlineData("bad/8")]
    public void InvalidNetworksAreRejectedAtCreation(string cidr) =>
        Assert.IsType<InvalidValueError>(RoutePrefix.Create(cidr).Error);

    [Theory]
    [InlineData("1.128.0.0/9", "255.128.0.0", null, RouteOperation.Add, 1)]
    [InlineData("fc00::/7", "fe00::", null, RouteOperation.Delete, 2)]
    [InlineData("198.51.100.0/24", "255.255.255.0", "203.0.113.1", RouteOperation.Delete, 2)]
    [InlineData("2001:db8::/32", "ffff:ffff::", "2001:db8:1::1", RouteOperation.Add, 1)]
    public void RouteMessageMatchesDarwinHeaderAndAlignedSocketAddresses(
        string cidr, string mask, string? gateway, RouteOperation operation, int type)
    {
        var message = PfRouteMessageBuilder.Build(RoutePrefix.Create(cidr).Value, 0x1234, 42, 73, operation, gateway);
        Assert.Equal(message.Length, BinaryPrimitives.ReadUInt16LittleEndian(message));
        Assert.Equal(5, message[2]);
        Assert.Equal(type, message[3]);
        Assert.Equal(gateway is null ? 0x801 : 0x803, BinaryPrimitives.ReadInt32LittleEndian(message.AsSpan(8)));
        Assert.Equal(7, BinaryPrimitives.ReadInt32LittleEndian(message.AsSpan(12)));
        Assert.Equal(73, BinaryPrimitives.ReadInt32LittleEndian(message.AsSpan(16)));
        Assert.Equal(42, BinaryPrimitives.ReadInt32LittleEndian(message.AsSpan(20)));

        var offset = 92;
        CheckAddress(cidr.Split('/')[0]);
        if (gateway is null)
        {
            // sockaddr_dl, AF_LINK, little-endian sdl_index, no link address or name.
            CheckSocketAddress([20, 18, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        else
        {
            CheckAddress(gateway);
        }

        CheckAddress(mask);
        Assert.Equal(message.Length, offset);

        void CheckAddress(string text)
        {
            var bytes = IPAddress.Parse(text).GetAddressBytes();
            CheckSocketAddress(bytes.Length == 4
                ? [16, 2, 0, 0, .. bytes, 0, 0, 0, 0, 0, 0, 0, 0]
                : [28, 30, 0, 0, 0, 0, 0, 0, .. bytes, 0, 0, 0, 0]);
        }

        void CheckSocketAddress(byte[] expected)
        {
            Assert.Equal(0, offset % 4);
            Assert.Equal(expected, message[offset..(offset + expected.Length)]);
            offset += expected.Length;
        }
    }

    [Fact]
    public async Task DrainIgnoresTimeoutsReportsPacketDeltasAndFlushesAtStop()
    {
        using var source = new PacketSource();
        var notifications = new List<long>();
        using var loop = new GuardDrainLoop(source, notifications.Add, source);
        await source.Idle.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.True(loop.IsRunning);
        Assert.Equal(3, loop.DroppedPacketCount);
        Assert.Equal(2, Assert.Single(notifications));

        await Task.Run(loop.Dispose).WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(loop.IsRunning);
        Assert.Equal([2L, 1L], notifications);
        Assert.Equal(3, loop.DroppedPacketCount);
    }

    private sealed class PacketSource : TimeProvider, IPacketDrainSource, IDisposable
    {
        private readonly ManualResetEventSlim _idle = new();
        private int _reads;
        public TaskCompletionSource Idle { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override long GetTimestamp() => _reads >= 4 ? TimestampFrequency : 0;

        public int ReadPacket(Span<byte> buffer, int timeoutMilliseconds)
        {
            switch (++_reads)
            {
                case 1:
                case 4:
                    return 0;
                case 2:
                case 3:
                case 5:
                    return 64;
                default:
                    Idle.TrySetResult();
                    _idle.Wait(timeoutMilliseconds);
                    return 0;
            }
        }

        public void Dispose() => _idle.Dispose();
    }

    [Fact]
    public void AtomicReplacementPreservesOpenReaderAndEnforcesReadCap()
    {
        using var sandbox = new RootTestDirectory();
        var files = sandbox.Files;
        files.PlaceFileAtomically("/state", "old"u8);
        using var original = File.OpenRead(Path.Combine(sandbox.Path, "state"));
        files.PlaceFileAtomically("/state", "updated"u8);

        Assert.True(files.VerifyRegularFile("/state"));
        Assert.Equal("updated"u8.ToArray(), files.ReadFileBounded("/state", 7));
        Assert.Throws<IOException>(() => files.ReadFileBounded("/state", 6));
        using var reader = new StreamReader(original);
        Assert.Equal("old", reader.ReadToEnd());
        Assert.Single(Directory.GetFileSystemEntries(sandbox.Path));
    }

    [Fact]
    public void LinkSwapChangesTargetAndLeafDeletionNeverFollowsIt()
    {
        using var sandbox = new RootTestDirectory();
        var files = sandbox.Files;
        files.PlaceFileAtomically("/a", "a"u8);
        files.PlaceFileAtomically("/b", "b"u8);
        files.SwapSymlinkAtomically("/active", "/a");
        Assert.Equal(Path.Combine(sandbox.Path, "a"), files.ReadLink("/active"));
        files.SwapSymlinkAtomically("/active", "/b");
        Assert.Equal(Path.Combine(sandbox.Path, "b"), files.ReadLink("/active"));
        Assert.Throws<IOException>(() => files.ReadFileBounded("/active", 1));
        files.DeleteFileNoFollow("/active");
        Assert.Null(files.ReadLink("/active"));
        Assert.Equal("b"u8.ToArray(), files.ReadFileBounded("/b", 1));
    }

    [Fact]
    public void RecursiveDeletionCannotEscapeThroughDirectoryLinks()
    {
        using var sandbox = new RootTestDirectory();
        var files = sandbox.Files;
        files.EnsureDirectory("/keep");
        files.PlaceFileAtomically("/keep/value", "safe"u8);
        files.EnsureDirectory("/tree/nested");
        files.PlaceFileAtomically("/tree/nested/value", "remove"u8);
        files.SwapSymlinkAtomically("/tree/link", "/keep");

        Assert.Throws<IOException>(() => files.DeleteFileNoFollow("/tree/link/value"));
        Assert.Throws<IOException>(() => files.DeleteDirectoryRecursive("/tree/link"));
        files.DeleteDirectoryRecursive("/tree");
        Assert.False(Directory.Exists(Path.Combine(sandbox.Path, "tree")));
        Assert.Equal("safe"u8.ToArray(), files.ReadFileBounded("/keep/value", 4));
    }

    [Fact]
    public async Task AllowedRequestReturnsMatchingIdAndPayload()
    {
        await using var server = new TestServer();
        using var stream = await server.ConnectAsync();
        await stream.WriteAsync(Request("status"), server.Token);
        var response = await server.ReadAsync(stream);
        Assert.Equal(new IpcResponseFrame(1, "status", true, Payload), response);
        Assert.Equal(1, server.Handled);
    }

    [Fact]
    public async Task UnauthenticatedPeerIsClosedBeforeReadingAFrame()
    {
        await using var server = new TestServer(authorized: false);
        using var stream = await server.ConnectAsync();
        Assert.Equal(0, await stream.ReadAsync(new byte[1], server.Token));
        Assert.Equal(1, server.Authenticated);
        Assert.Equal(0, server.Handled);
    }

    [Theory]
    [InlineData(IpcSocketKind.RootDaemon, IpcSocketKind.RootLocal, IpcCommandKind.AnchorApproveBaselineDigest)]
    [InlineData(IpcSocketKind.RootLocal, IpcSocketKind.RootDaemon, IpcCommandKind.ConfigSubmitRevision)]
    public async Task CommandAllowedOnlyOnTheOtherSocketIsRefused(
        IpcSocketKind target, IpcSocketKind allowed, IpcCommandKind command)
    {
        await using var server = new TestServer(target);
        var bytes = IpcFraming.EncodeRequest(new(1, command, "cross"), allowed).Value;
        await server.AssertRefusedAsync(bytes);
    }

    [Fact]
    public async Task DuplicateEnvelopeKeyIsRefusedBeforeDispatch()
    {
        await using var server = new TestServer();
        var body = """{"protocolVersion":1,"command":1,"requestId":"a","requestId":"b"}"""u8;
        var bytes = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32BigEndian(bytes, body.Length);
        body.CopyTo(bytes.AsSpan(4));
        await server.AssertRefusedAsync(bytes);
    }

    [Fact]
    public async Task OversizeLengthClosesLocalSocketWithoutWaitingForBody()
    {
        await using var server = new TestServer();
        using var stream = await server.ConnectAsync();
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, IpcSocketPolicy.RootLocalMaxFrameBytes + 1);
        await stream.WriteAsync(header, server.Token);
        Assert.Equal(0, await stream.ReadAsync(new byte[1], server.Token));
        Assert.Equal(0, server.Handled);
    }

    [Fact]
    public async Task SaturatedServerClosesExcessConnectionAndCompletesAllAdmittedRequests()
    {
        var limit = IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.RootLocal);
        await using var server = new TestServer(hold: true);
        var clients = new List<NetworkStream>();
        try
        {
            for (var i = 0; i < limit; ++i)
            {
                var client = await server.ConnectAsync();
                clients.Add(client);
                await client.WriteAsync(Request($"request-{i}"), server.Token);
            }

            await server.Saturated.Task.WaitAsync(server.Token);
            using var excess = await server.ConnectAsync();
            Assert.Equal(0, await excess.ReadAsync(new byte[1], server.Token));
            Assert.Equal(limit, server.Authenticated);
            server.Release.TrySetResult();
            for (var i = 0; i < limit; ++i)
            {
                Assert.Equal(new IpcResponseFrame(1, $"request-{i}", true, Payload), await server.ReadAsync(clients[i]));
            }
        }
        finally
        {
            server.Release.TrySetResult();
            foreach (var client in clients)
            {
                client.Dispose();
            }
        }
    }

    private const string Payload = """{"generation":17}""";

    private static byte[] Request(string id) =>
        IpcFraming.EncodeRequest(new(1, IpcCommandKind.RootGetStatus, id, Payload), IpcSocketKind.RootLocal).Value;

    private sealed class TestServer : IPeerAuthenticator, IAsyncDisposable
    {
        private readonly RootTestDirectory _sandbox = new();
        private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(4));
        private readonly IpcSocketKind _kind;
        private readonly bool _authorized;
        private readonly Task _running;
        public readonly TaskCompletionSource Saturated = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int Authenticated;
        public int Handled;
        public CancellationToken Token => _stop.Token;

        public TestServer(IpcSocketKind kind = IpcSocketKind.RootLocal, bool authorized = true, bool hold = false)
        {
            _kind = kind;
            _authorized = authorized;
            if (!hold)
            {
                Release.SetResult();
            }

            var server = new BoundedUdsServer("/s.sock", kind, this, HandleAsync, sandboxRoot: _sandbox.Path);
            _running = server.RunAsync(Token);
        }

        public PeerIdentity? Authenticate(Socket socket, IpcSocketKind socketKind)
        {
            Interlocked.Increment(ref Authenticated);
            return _authorized ? new PeerIdentity(501, 123) : null;
        }

        private async Task<IpcResponseFrame> HandleAsync(UdsRequestContext context, CancellationToken token)
        {
            if (Interlocked.Increment(ref Handled) == IpcSocketPolicy.MaxConcurrentConnections(_kind))
            {
                Saturated.TrySetResult();
            }

            await Release.Task.WaitAsync(token);
            return new(1, context.Request.RequestId, true, context.Request.PayloadJson);
        }

        public async Task<NetworkStream> ConnectAsync()
        {
            var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(Path.Combine(_sandbox.Path, "s.sock")), Token);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }

        public async Task<IpcResponseFrame> ReadAsync(NetworkStream stream)
        {
            var header = new byte[4];
            await stream.ReadExactlyAsync(header, Token);
            var payload = new byte[IpcFraming.ReadPayloadLength(header, _kind).Value];
            await stream.ReadExactlyAsync(payload, Token);
            return IpcFraming.DecodeResponsePayload(payload, _kind).Value;
        }

        public async Task AssertRefusedAsync(byte[] bytes)
        {
            using var stream = await ConnectAsync();
            await stream.WriteAsync(bytes, Token);
            var response = await ReadAsync(stream);
            Assert.False(response.Ok);
            Assert.Equal(ErrorCode.ProtocolViolation, response.Error?.Code);
            Assert.Equal(0, Handled);
        }

        public async ValueTask DisposeAsync()
        {
            _stop.Cancel();
            try
            {
                await _running.WaitAsync(TimeSpan.FromSeconds(3));
            }
            finally
            {
                _stop.Dispose();
                _sandbox.Dispose();
            }
        }
    }
}

internal sealed class RootTestDirectory : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("sb-rt-");
    public string Path => _directory.FullName.StartsWith("/var/", StringComparison.Ordinal) ||
        _directory.FullName.StartsWith("/tmp/", StringComparison.Ordinal)
        ? "/private" + _directory.FullName : _directory.FullName;
    public RootFilesystem Files => new(Path);
    public void Dispose() => _directory.Delete(recursive: true);
}
