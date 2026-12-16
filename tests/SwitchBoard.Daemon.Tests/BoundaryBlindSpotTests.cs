using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Daemon.Ipc;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Machine.MacOS.PropertyLists;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Transport;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// Closes non-root security verification blind spots across Darwin LOCAL_PEERCRED/Libinfo,
/// launchd loopback socket validation, Kestrel protocol/body/header bounds, control-socket
/// concurrency saturation, and CoreFoundation CFRelease leak resistance.
/// </summary>
public sealed class BoundaryBlindSpotTests
{
    // Valid bplist00 encoding {"count": 42, "enabled": true, "label": "switchboard.test"}.
    private static readonly byte[] ValidBinaryPlist = Convert.FromHexString(
        "62706c6973743030d301020304050655636f756e7457656e61626c6564556c6162656c102a095f1010" +
        "737769746368626f6172642e74657374080f151d232526000000000000010100000000000000070000" +
        "0000000000000000000000000039");

    [Fact]
    public async Task ControlPeerAuthenticatorReadsRealKernelPeerCredentialsAndRejectsUnknownOperators()
    {
        var dir = Directory.CreateTempSubdirectory("sb-peercred-");
        try
        {
            var sockPath = Path.Combine(dir.FullName, "control.sock");
            using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(sockPath));
            listener.Listen(2);

            using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            var acceptTask = listener.AcceptAsync();
            await client.ConnectAsync(new UnixDomainSocketEndPoint(sockPath));
            using var accepted = await acceptTask;

            var selfUid = ControlPeerAuthenticator.GetEffectiveUid();
            Assert.Equal(selfUid, ControlPeerAuthenticator.Authenticate(accepted, allowOwnUid: true));
            Assert.Equal(selfUid, ControlPeerAuthenticator.Authenticate(client, allowOwnUid: true));

            using var unconnected = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            Assert.Null(ControlPeerAuthenticator.Authenticate(unconnected, allowOwnUid: true));

            // Root (uid 0) is always permitted on control.sock; an unmapped high UID fails closed via live Darwin Libinfo.
            Assert.True(ControlPeerAuthenticator.IsOperator(0, allowOwnUid: false));
            Assert.False(ControlPeerAuthenticator.IsOperator(uint.MaxValue - 1, allowOwnUid: false));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void LaunchdSocketActivatorAcceptsOnlyLoopbackOnProductionPort()
    {
        Assert.True(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn(IPAddress.Loopback, DaemonOptions.ProductionPort)));
        Assert.True(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn6(IPAddress.IPv6Loopback, DaemonOptions.ProductionPort)));

        // Wrong port, wildcard bindings, LAN/link-local addresses, and malformed Darwin sockaddr headers must fail closed.
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn(IPAddress.Loopback, DaemonOptions.ProductionPort + 1)));
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn6(IPAddress.IPv6Loopback, DaemonOptions.ProductionPort + 1)));
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn(IPAddress.Any, DaemonOptions.ProductionPort)));
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn(IPAddress.Parse("192.168.1.10"), DaemonOptions.ProductionPort)));
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn6(IPAddress.IPv6Any, DaemonOptions.ProductionPort)));
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(MakeSockAddrIn6(IPAddress.Parse("fe80::1"), DaemonOptions.ProductionPort)));

        var badLen = MakeSockAddrIn(IPAddress.Loopback, DaemonOptions.ProductionPort);
        badLen[0] = 15;
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(badLen));

        var badFamily = MakeSockAddrIn(IPAddress.Loopback, DaemonOptions.ProductionPort);
        badFamily[1] = 30;
        Assert.False(LaunchdSocketActivator.IsExpectedAddress(badFamily));

        Assert.False(LaunchdSocketActivator.IsExpectedAddress(new byte[8]));
        Assert.False(LaunchdSocketActivator.IsLoopbackListener(-1));

        // Live Darwin getsockname P/Invoke check: a loopback TCP listener on an ephemeral port (!= 7780) is rejected.
        using var ephemeral = new TcpListener(IPAddress.Loopback, 0);
        ephemeral.Start();
        var port = ((IPEndPoint)ephemeral.LocalEndpoint).Port;
        if (port != DaemonOptions.ProductionPort)
        {
            Assert.False(LaunchdSocketActivator.IsLoopbackListener((int)ephemeral.Server.Handle));
        }

        GC.KeepAlive(ephemeral);
    }

    [Fact]
    public void LaunchdSocketActivatorValidatesLiveDarwinListeningSocketsAndRejectsNonListeningSockets()
    {
        var (ipv4Listener, ipv6Listener, port) = BindDualLoopbackListeners();
        using (ipv4Listener)
        using (ipv6Listener)
        {
            Assert.True(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)ipv4Listener.Handle, port));
            Assert.True(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)ipv6Listener.Handle, port));
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)ipv4Listener.Handle, port == 65535 ? port - 1 : port + 1));

            // Bound-but-not-listening TCP sockets on both families must fail closed (TSI_S_CLOSED != TSI_S_LISTEN).
            using var boundOnlyV4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            boundOnlyV4.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var boundV4Port = ((IPEndPoint)boundOnlyV4.LocalEndPoint!).Port;
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)boundOnlyV4.Handle, boundV4Port));

            using var boundOnlyV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false };
            boundOnlyV6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            var boundV6Port = ((IPEndPoint)boundOnlyV6.LocalEndPoint!).Port;
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)boundOnlyV6.Handle, boundV6Port));

            // Connected TCP client and accepted server sockets must fail closed (TSI_S_ESTABLISHED != TSI_S_LISTEN).
            using var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            client.Connect(IPAddress.Loopback, port);
            using var accepted = ipv4Listener.Accept();
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)client.Handle, ((IPEndPoint)client.LocalEndPoint!).Port));
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)accepted.Handle, port));

            // Bound UDP datagram sockets must fail closed.
            using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            udp.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)udp.Handle, ((IPEndPoint)udp.LocalEndPoint!).Port));

            // Wildcard listening sockets (0.0.0.0 and ::) must fail closed.
            using var wildcardV4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            wildcardV4.Bind(new IPEndPoint(IPAddress.Any, 0));
            wildcardV4.Listen(4);
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)wildcardV4.Handle, ((IPEndPoint)wildcardV4.LocalEndPoint!).Port));

            using var wildcardV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false };
            wildcardV6.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
            wildcardV6.Listen(4);
            Assert.False(LaunchdSocketActivator.IsListeningLoopbackTcpSocket((int)wildcardV6.Handle, ((IPEndPoint)wildcardV6.LocalEndPoint!).Port));

            // Duplicate address family must be rejected atomically before any listener is kept.
            using var duplicateActivator = new LaunchdSocketActivator();
            var dupError = Assert.Throws<IOException>(() =>
                duplicateActivator.AcquireForTesting(
                    [LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv4Listener.Handle),
                     LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv4Listener.Handle)], port));
            Assert.Contains("Duplicate HTTPS listener family", dupError.Message, StringComparison.Ordinal);

            // Mixing a valid listening socket with a non-listening socket must reject the entire set.
            using var mixedActivator = new LaunchdSocketActivator();
            var mixedError = Assert.Throws<IOException>(() =>
                mixedActivator.AcquireForTesting(
                    [LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv4Listener.Handle),
                     LaunchdSocketActivator.DuplicateDescriptorForTesting((int)boundOnlyV4.Handle)], port));
            Assert.Contains("Unexpected HTTPS listener address", mixedError.Message, StringComparison.Ordinal);

            // Both valid listening dual-loopback sockets succeed together.
            using var validActivator = new LaunchdSocketActivator();
            validActivator.AcquireForTesting(
                [LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv4Listener.Handle),
                 LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv6Listener.Handle)], port);
        }
    }

    [Fact]
    public async Task SwitchBoardDaemonHostServesTlsOverPreBoundDualLoopbackSocketsFromPemFiles()
    {
        var sandboxRoot = "/private/tmp/sb-l-" + Guid.NewGuid().ToString("N")[..10];
        Directory.CreateDirectory(sandboxRoot);
        try
        {
            var clock = new TestClock();
            using var generated = ScopedRootCaGenerator.Generate(clock);
            var leafDir = Path.Combine(sandboxRoot, "Library", "Application Support", "SwitchBoard", "tls", "leaf");
            Directory.CreateDirectory(leafDir);
            var leafPemPath = Path.Combine(leafDir, "leaf.pem");
            var leafKeyPath = Path.Combine(leafDir, "leaf.key");
            File.WriteAllText(leafPemPath, generated.LeafCertificate.ExportCertificatePem());
            File.WriteAllText(leafKeyPath, generated.LeafKey.ExportPkcs8PrivateKeyPem());
            var expectedSpkiHash = Convert.ToHexStringLower(SHA256.HashData(generated.LeafCertificate.PublicKey.ExportSubjectPublicKeyInfo()));

            var (ipv4Listener, ipv6Listener, port) = BindDualLoopbackListeners();
            int fd4, fd6;
            using (ipv4Listener)
            using (ipv6Listener)
            {
                fd4 = LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv4Listener.Handle);
                fd6 = LaunchdSocketActivator.DuplicateDescriptorForTesting((int)ipv6Listener.Handle);
            }

            var options = new DaemonOptions
            {
                SandboxRoot = sandboxRoot,
                Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(sandboxRoot, clock),
                HttpsPort = port,
                LeafCertificatePath = leafPemPath,
                LeafPrivateKeyPath = leafKeyPath,
                OverrideCertificate = null,
            };
            var runtime = SwitchBoardRuntime.Create(options.Runtime);
            await using var host = SwitchBoardDaemonHost.CreateForLaunchdActivationTest(
                options, runtime, () => [fd4, fd6], port);

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var started = await host.StartAsync(timeout.Token);
            Assert.True(started.IsSuccess, started.IsFailure ? $"{started.Error.Code}: {started.Error.Message}" : null);
            Assert.Equal(port, host.BoundHttpsPort);

            // Prove real TLS handshakes + HTTP /health responses succeed over BOTH pre-bound IPv4 and IPv6 descriptors.
            foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                using var tcp = new TcpClient(address.AddressFamily);
                await tcp.ConnectAsync(address, port, timeout.Token);
                using var tls = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
                    cert is X509Certificate2 leaf &&
                    Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo())) == expectedSpkiHash);
                await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "switchboard.localhost" }, timeout.Token);

                var requestBytes = Encoding.ASCII.GetBytes($"GET /health HTTP/1.1\r\nHost: switchboard.localhost:{port}\r\nConnection: close\r\n\r\n");
                await tls.WriteAsync(requestBytes, timeout.Token);
                using var reader = new StreamReader(tls, Encoding.ASCII);
                var statusLine = await reader.ReadLineAsync(timeout.Token);
                Assert.NotNull(statusLine);
                Assert.StartsWith("HTTP/1.1 200", statusLine, StringComparison.Ordinal);
            }
        }
        finally
        {
            if (Directory.Exists(sandboxRoot)) Directory.Delete(sandboxRoot, recursive: true);
        }
    }

    [Fact]
    public async Task DaemonStartupFailureReportsSafeStageAndSanitizesForSyslog()
    {
        var sandboxRoot = "/private/tmp/sb-d-" + Guid.NewGuid().ToString("N")[..10];
        Directory.CreateDirectory(sandboxRoot);
        try
        {
            var clock = new TestClock();
            var missingSecretPath = Path.Combine(sandboxRoot, "super-secret-leaf-name.key");
            var options = new DaemonOptions
            {
                SandboxRoot = sandboxRoot,
                Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(sandboxRoot, clock),
                HttpsPort = 0,
                LeafCertificatePath = Path.Combine(sandboxRoot, "missing.pem"),
                LeafPrivateKeyPath = missingSecretPath,
                OverrideCertificate = null,
            };
            var runtime = SwitchBoardRuntime.Create(options.Runtime);
            await using var missingCertHost = new SwitchBoardDaemonHost(options, runtime);
            var certFailure = await missingCertHost.StartAsync();
            Assert.True(certFailure.IsFailure);
            Assert.Contains("load-tls-certificate", certFailure.Error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("super-secret-leaf-name", certFailure.Error.Message, StringComparison.Ordinal);

            // Invalid non-listening descriptor fails at launchd-socket-activation with exact safe reason.
            using var boundOnly = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            boundOnly.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var boundPort = ((IPEndPoint)boundOnly.LocalEndPoint!).Port;
            var activationRuntime = SwitchBoardRuntime.Create(options.Runtime);
            await using var activationHost = SwitchBoardDaemonHost.CreateForLaunchdActivationTest(
                options, activationRuntime, () => [LaunchdSocketActivator.DuplicateDescriptorForTesting((int)boundOnly.Handle)], boundPort);
            var activationFailure = await activationHost.StartAsync();
            Assert.True(activationFailure.IsFailure);
            Assert.Contains("launchd-socket-activation", activationFailure.Error.Message, StringComparison.Ordinal);
            Assert.Contains("Expected a listening TCP socket.", activationFailure.Error.Message, StringComparison.Ordinal);

            // Syslog sanitizer strips format specifiers, control chars, and bounds length.
            var sanitized = DaemonDiagnosticLog.SanitizeForSyslog("stage 'test' %s%n%x\r\n\0" + new string('a', 400));
            Assert.DoesNotContain('%', sanitized);
            Assert.DoesNotContain('\r', sanitized);
            Assert.DoesNotContain('\n', sanitized);
            Assert.DoesNotContain('\0', sanitized);
            Assert.True(sanitized.Length <= 240);
        }
        finally
        {
            if (Directory.Exists(sandboxRoot)) Directory.Delete(sandboxRoot, recursive: true);
        }
    }

    private static (Socket Ipv4, Socket Ipv6, int Port) BindDualLoopbackListeners()
    {
        for (var attempt = 0; attempt < 16; attempt++)
        {
            var ipv4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                ipv4.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                ipv4.Listen(16);
                var port = ((IPEndPoint)ipv4.LocalEndPoint!).Port;
                var ipv6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false };
                try
                {
                    ipv6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, port));
                    ipv6.Listen(16);
                    return (ipv4, ipv6, port);
                }
                catch (SocketException)
                {
                    ipv6.Dispose();
                    ipv4.Dispose();
                }
            }
            catch
            {
                ipv4.Dispose();
                throw;
            }
        }

        throw new IOException("Could not bind a matching ephemeral port on both 127.0.0.1 and [::1].");
    }

    [Fact]
    public async Task KestrelEnforcesBodyLimitHeaderLimitDuplicateKeyAndUnknownPropertyRejection()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var op = await app.IssueAsync(AccessPermission.Operate);

        // 1. Small-body route (> 64 KiB) returns 413 RequestEntityTooLarge and omits the Server header.
        var oversizedJson = "{\"exitName\":\"" + new string('a', SecurityMiddleware.SmallBodyLimit + 2048) + "\",\"timeoutMilliseconds\":2000}";
        using (var request = new HttpRequestMessage(HttpMethod.Post, "/v1/network/routing/delay"))
        {
            request.Headers.Authorization = new("Bearer", op.PlaintextSecret);
            request.Content = new StringContent(oversizedJson, Encoding.UTF8, "application/json");
            using var response = await app.SendRawAsync(request);
            Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
            Assert.False(response.Headers.Contains("Server"));
        }

        // 2. Duplicate JSON property names are rejected with 400 BadRequest.
        using (var request = new HttpRequestMessage(HttpMethod.Post, "/v1/network/routing/delay"))
        {
            request.Headers.Authorization = new("Bearer", op.PlaintextSecret);
            request.Content = new StringContent(
                """{"exitName":"Tokyo 01","exitName":"Singapore 01","timeoutMilliseconds":2000}""",
                Encoding.UTF8, "application/json");
            using var response = await app.SendRawAsync(request);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        // 3. Unknown / unmapped JSON properties are rejected with 400 BadRequest.
        using (var request = new HttpRequestMessage(HttpMethod.Post, "/v1/network/routing/delay"))
        {
            request.Headers.Authorization = new("Bearer", op.PlaintextSecret);
            request.Content = new StringContent(
                """{"exitName":"Tokyo 01","timeoutMilliseconds":2000,"unexpectedField":true}""",
                Encoding.UTF8, "application/json");
            using var response = await app.SendRawAsync(request);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        // 4. Total request headers exceeding Kestrel's 16 KiB limit are rejected with 431 RequestHeaderFieldsTooLarge.
        using (var request = new HttpRequestMessage(HttpMethod.Get, "/v1/platform/auth/me"))
        {
            request.Headers.Authorization = new("Bearer", op.PlaintextSecret);
            var chunk = new string('h', 4096);
            for (var i = 0; i < 6; i++)
            {
                request.Headers.TryAddWithoutValidation($"X-Pad-{i}", chunk);
            }

            using var response = await app.SendRawAsync(request);
            Assert.Equal(HttpStatusCode.RequestHeaderFieldsTooLarge, response.StatusCode);
        }
    }

    [Fact]
    public async Task ControlSocketServerDropsExcessConcurrentConnectionsAndRecovers()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var limit = IpcSocketPolicy.MaxConcurrentConnections(IpcSocketKind.DaemonControl);
        var held = new List<Socket>(limit);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var endpoint = new UnixDomainSocketEndPoint(app.ControlSocketPath);
            for (var i = 0; i < limit; i++)
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                held.Add(socket);
                await socket.ConnectAsync(endpoint, timeout.Token);
                // Write a single partial header byte so ServeAsync enters and holds its slot waiting for the frame.
                await socket.SendAsync(new byte[] { 0x00 }, SocketFlags.None, timeout.Token);
            }

            // Once the accept loop absorbs all `limit` connections, the very next connection must be dropped (EOF).
            var dropped = false;
            for (var attempt = 0; attempt < 20 && !dropped; attempt++)
            {
                using var excess = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                using var probeTimeout = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
                try
                {
                    await excess.ConnectAsync(endpoint, probeTimeout.Token);
                    var read = await excess.ReceiveAsync(new byte[1], SocketFlags.None, probeTimeout.Token);
                    if (read == 0)
                    {
                        dropped = true;
                    }
                }
                catch (OperationCanceledException)
                {
                    await Task.Delay(25, timeout.Token);
                }
                catch (SocketException)
                {
                    dropped = true;
                }
            }

            Assert.True(dropped, $"ControlSocketServer did not drop connections past MaxConcurrentConnections={limit}.");
        }
        finally
        {
            foreach (var socket in held)
            {
                socket.Dispose();
            }
        }

        // After releasing the idle sockets, control.sock must promptly accept and answer fresh requests.
        HealthResponse? health = null;
        for (var attempt = 0; attempt < 20 && health is null; attempt++)
        {
            try
            {
                health = await app.ControlAsync<HealthResponse>(IpcCommandKind.HealthGet);
            }
            catch (Exception) when (attempt < 19)
            {
                await Task.Delay(25, timeout.Token);
            }
        }

        Assert.NotNull(health);
        Assert.Equal("ok", health.Status);
    }

    [Fact]
    public void PropertyListReaderReleasesCoreFoundationHandlesAcrossTenThousandReadsWithoutLeak()
    {
        var reader = new PropertyListReader(new PropertyListLimits(MostBytes: 65_536, MostDepth: 8, MostValues: 64, MostContent: 16_384));

        // 4 KiB XML plist so leaking 10,000 CFData/CFPropertyList allocations would exceed tens of megabytes.
        var validXml = Encoding.UTF8.GetBytes(
            """<?xml version="1.0" encoding="UTF-8"?>""" +
            """<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">""" +
            "<plist version=\"1.0\"><dict>" +
            "<key>Label</key><string>switchboard.probe</string>" +
            "<key>Count</key><integer>42</integer>" +
            "<key>Enabled</key><true/>" +
            "<key>Blob</key><string>" + new string('p', 4096) + "</string>" +
            "</dict></plist>");

        var tooDeepXml = Encoding.UTF8.GetBytes(
            """<?xml version="1.0" encoding="UTF-8"?>""" +
            "<plist version=\"1.0\">" +
            string.Concat(Enumerable.Repeat("<array>", 12)) +
            "<integer>1</integer>" +
            string.Concat(Enumerable.Repeat("</array>", 12)) +
            "</plist>");

        var malformed = Encoding.UTF8.GetBytes("<not-a-plist>" + new string('z', 2048));

        // Warm up CoreFoundation caches and JIT before sampling process resident memory.
        for (var i = 0; i < 200; i++)
        {
            Assert.True(reader.Read(validXml).IsSuccess);
            Assert.True(reader.Read(ValidBinaryPlist).IsSuccess);
            Assert.True(reader.Read(tooDeepXml).IsFailure);
            Assert.True(reader.Read(malformed).IsFailure);
            Assert.Equal(0, reader.Outstanding);
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var beforeRss = Process.GetCurrentProcess().WorkingSet64;

        for (var i = 0; i < 10_000; i++)
        {
            switch (i % 4)
            {
                case 0:
                    Assert.True(reader.Read(validXml).IsSuccess);
                    break;
                case 1:
                    Assert.True(reader.Read(ValidBinaryPlist).IsSuccess);
                    break;
                case 2:
                    Assert.True(reader.Read(tooDeepXml).IsFailure);
                    break;
                default:
                    Assert.True(reader.Read(malformed).IsFailure);
                    break;
            }

            Assert.Equal(0, reader.Outstanding);
        }

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var afterRss = Process.GetCurrentProcess().WorkingSet64;
        var growthBytes = afterRss - beforeRss;
        Assert.True(growthBytes < 32L * 1024 * 1024,
            $"Unexpected process working-set growth across 10,000 plist reads: {growthBytes / (1024.0 * 1024.0):F2} MiB.");
    }

    private static byte[] MakeSockAddrIn(IPAddress address, int port)
    {
        var raw = new byte[16];
        raw[0] = 16;
        raw[1] = 2; // AF_INET
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)port);
        address.GetAddressBytes().CopyTo(raw, 4);
        return raw;
    }

    private static byte[] MakeSockAddrIn6(IPAddress address, int port)
    {
        var raw = new byte[28];
        raw[0] = 28;
        raw[1] = 30; // AF_INET6
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)port);
        address.GetAddressBytes().CopyTo(raw, 8);
        return raw;
    }
}
