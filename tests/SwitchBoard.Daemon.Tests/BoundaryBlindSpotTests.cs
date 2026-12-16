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
    public async Task SwitchBoardDaemonHostServesTlsDirectlyOnDualLoopbackFromPemFilesAndRejectsInvalidBindOptions()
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

            var port = ReserveFreeDualLoopbackPort();
            var options = new DaemonOptions
            {
                SandboxRoot = sandboxRoot,
                Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(sandboxRoot, clock),
                HttpsPort = port,
                BindDualLoopback = true,
                LeafCertificatePath = leafPemPath,
                LeafPrivateKeyPath = leafKeyPath,
                OverrideCertificate = null,
            };
            var runtime = SwitchBoardRuntime.Create(options.Runtime);
            await using var host = new SwitchBoardDaemonHost(options, runtime);

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var started = await host.StartAsync(timeout.Token);
            Assert.True(started.IsSuccess, started.IsFailure ? $"{started.Error.Code}: {started.Error.Message}" : null);
            Assert.Equal(port, host.BoundHttpsPort);

            // Prove real TLS handshakes + HTTP /health responses succeed directly over BOTH 127.0.0.1 and [::1].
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

            // Stopping the host must close the listeners immediately (ECONNREFUSED, zero hung connections).
            await host.StopAsync(timeout.Token);
            foreach (var address in new[] { IPAddress.Loopback, IPAddress.IPv6Loopback })
            {
                using var probe = new TcpClient(address.AddressFamily);
                await Assert.ThrowsAsync<SocketException>(() => probe.ConnectAsync(address, port, timeout.Token).AsTask());
            }

            // Production options must refuse non-7780 ports and BindDualLoopback requires an explicit non-zero port.
            var badProdOptions = new DaemonOptions
            {
                SandboxRoot = null,
                HttpsPort = 7781,
                Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(sandboxRoot, clock),
            };
            await using var badProdHost = new SwitchBoardDaemonHost(badProdOptions, SwitchBoardRuntime.Create(badProdOptions.Runtime));
            var badProdResult = await badProdHost.StartAsync(timeout.Token);
            Assert.True(badProdResult.IsFailure);

            var badDualOptions = options with { HttpsPort = 0, BindDualLoopback = true };
            await using var badDualHost = new SwitchBoardDaemonHost(badDualOptions, SwitchBoardRuntime.Create(badDualOptions.Runtime));
            var badDualResult = await badDualHost.StartAsync(timeout.Token);
            Assert.True(badDualResult.IsFailure);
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

    private static int ReserveFreeDualLoopbackPort()
    {
        for (var attempt = 0; attempt < 16; attempt++)
        {
            using var ipv4 = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            ipv4.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var port = ((IPEndPoint)ipv4.LocalEndPoint!).Port;
            using var ipv6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp) { DualMode = false };
            try
            {
                ipv6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, port));
                return port;
            }
            catch (SocketException)
            {
            }
        }

        throw new IOException("Could not find a matching free port on both 127.0.0.1 and [::1].");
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
            Assert.True(response.Headers.ConnectionClose);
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
}
