using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Launchd;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

public sealed class MacSystemHealthTests
{
    [Fact]
    public void ParseLaunchctlPrintReadsExitedDaemonWithNestedActiveEndpoints()
    {
        const string output = """
            system/com.switchboard.daemon = {
            	active count = 0
            	path = /Library/LaunchDaemons/com.switchboard.daemon.plist
            	state = spawn scheduled
            	runs = 1
            	last exit code = 1
            	sockets = {
            		https = {
            			state = active
            		}
            	}
            	job state = exited
            }
            """;

        var status = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, output);
        Assert.NotNull(status);
        Assert.Equal(LaunchdJobRenderer.DaemonLabel, status.Label);
        Assert.Equal("spawn scheduled", status.State);
        Assert.Equal("exited", status.JobState);
        Assert.Equal(1, status.Runs);
        Assert.Equal(1, status.LastExitCode);
        Assert.Null(status.LastTerminatingSignal);
        Assert.True(status.HasExitedNonZero);
    }

    [Fact]
    public void ParseLaunchctlPrintHandlesRunningExConfigSignalAndUnknownOutput()
    {
        const string running = """
            system/com.switchboard.root = {
            	state = running
            	runs = 1
            	pid = 3968
            	last exit code = (never exited)
            		state = active
            	job state = running
            }
            """;
        var runningStatus = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.RootLabel, running);
        Assert.NotNull(runningStatus);
        Assert.Equal("running", runningStatus.State);
        Assert.Equal("running", runningStatus.JobState);
        Assert.Equal(1, runningStatus.Runs);
        Assert.Null(runningStatus.LastExitCode);
        Assert.False(runningStatus.HasExitedNonZero);

        const string exConfig = """
            	state = waiting
            	runs = 2
            	last exit code = 78: EX_CONFIG
            	job state = exited
            """;
        var exConfigStatus = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, exConfig);
        Assert.NotNull(exConfigStatus);
        Assert.Equal(78, exConfigStatus.LastExitCode);
        Assert.True(exConfigStatus.HasExitedNonZero);

        const string exitedZero = """
            	state = waiting
            	runs = 1
            	last exit code = 0
            	job state = exited
            """;
        var zeroStatus = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, exitedZero);
        Assert.NotNull(zeroStatus);
        Assert.Equal(0, zeroStatus.LastExitCode);
        Assert.False(zeroStatus.HasExitedNonZero);

        const string signaled = """
            	state = waiting
            	runs = 1
            	last terminating signal = SIGABRT
            	job state = exited
            """;
        var signaledStatus = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, signaled);
        Assert.NotNull(signaledStatus);
        Assert.Equal("SIGABRT", signaledStatus.LastTerminatingSignal);
        Assert.True(signaledStatus.HasExitedNonZero);

        const string respawnedRunning = """
            	state = running
            	runs = 2
            	last exit code = 1
            	job state = running
            """;
        var respawnedStatus = MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, respawnedRunning);
        Assert.NotNull(respawnedStatus);
        Assert.Equal(1, respawnedStatus.LastExitCode);
        Assert.False(respawnedStatus.HasExitedNonZero);

        Assert.Null(MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, "Could not find service"));
        Assert.Null(MacSystem.ParseLaunchctlPrint(LaunchdJobRenderer.DaemonLabel, ""));
    }

    [Fact]
    public void VerifyHealthRetriesTransientOperationCanceledExceptionAndSucceeds() => WithHarness((system, installer, source, _) =>
    {
        system.DaemonCheckResults.Enqueue(new OperationCanceledException("Timed out waiting for daemon HTTPS TLS handshake on 127.0.0.1:7780."));
        system.DaemonCheckResults.Enqueue(new OperationCanceledException("Timed out waiting for daemon HTTPS TLS handshake on [::1]:7780."));
        system.ServiceStatuses[LaunchdJobRenderer.DaemonLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.DaemonLabel, "running", "running", 1, null, null);

        var result = installer.Install(source);
        Assert.True(result.IsSuccess, result.IsFailure ? $"{result.Error.Code}: {result.Error.Message}" : null);
        Assert.Equal(3, system.DaemonCheckCalls);
    });

    [Fact]
    public void VerifyHealthFailsFastWithExitCodeAndSubcheckWhenDaemonExitedNonZero() => WithHarness((system, installer, source, layout) =>
    {
        system.DaemonCheckResults.Enqueue(new OperationCanceledException("Timed out waiting for daemon HTTPS TLS handshake on 127.0.0.1:7780."));
        system.ServiceStatuses[LaunchdJobRenderer.DaemonLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.DaemonLabel, "spawn scheduled", "exited", 1, 1, null);

        var result = installer.Install(source);
        var error = Assert.IsType<UnavailableError>(result.Error);
        Assert.Equal(1, system.DaemonCheckCalls);
        Assert.Contains("com.switchboard.daemon", error.Message, StringComparison.Ordinal);
        Assert.Contains("exited with code 1", error.Message, StringComparison.Ordinal);
        Assert.Contains("daemon HTTPS switchboard.localhost:7780", error.Message, StringComparison.Ordinal);
        Assert.Contains("127.0.0.1:7780", error.Message, StringComparison.Ordinal);
        Assert.Contains("switchboard-daemon", error.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(layout.ReleaseStatePath));
        Assert.False(File.Exists(layout.DaemonPlistPath));
    });

    [Fact]
    public void VerifyHealthFailsFastWithExitCodeWhenRootExitedNonZero() => WithHarness((system, installer, source, _) =>
    {
        system.RootCheckResults.Enqueue(new SocketException((int)SocketError.ConnectionRefused));
        system.ServiceStatuses[LaunchdJobRenderer.RootLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.RootLabel, "waiting", "exited", 1, 1, null);

        var result = installer.Install(source);
        var error = Assert.IsType<UnavailableError>(result.Error);
        Assert.Equal(1, system.RootCheckCalls);
        Assert.Equal(0, system.DaemonCheckCalls);
        Assert.Contains("com.switchboard.root", error.Message, StringComparison.Ordinal);
        Assert.Contains("exited with code 1", error.Message, StringComparison.Ordinal);
        Assert.Contains("root local.sock", error.Message, StringComparison.Ordinal);
        Assert.Contains("switchboard-root", error.Message, StringComparison.Ordinal);
    });

    [Fact]
    public void VerifyHealthExhaustedTimeoutsNameSubcheckAndServiceState() => WithHarness((system, installer, source, _) =>
    {
        system.AlwaysThrowOnDaemonCheck = () =>
            new OperationCanceledException("Timed out waiting for daemon HTTPS TLS handshake on [::1]:7780.");
        system.AdvanceClockPerDaemonCall = TimeSpan.FromSeconds(10);
        system.ServiceStatuses[LaunchdJobRenderer.DaemonLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.DaemonLabel, "running", "running", 1, null, null);

        var result = installer.Install(source);
        var error = Assert.IsType<TimeoutError>(result.Error);
        Assert.True(system.DaemonCheckCalls >= 3);
        Assert.Contains("daemon HTTPS switchboard.localhost:7780", error.Message, StringComparison.Ordinal);
        Assert.Contains("[::1]:7780", error.Message, StringComparison.Ordinal);
        Assert.Contains("com.switchboard.daemon state=running", error.Message, StringComparison.Ordinal);
    });

    [Fact]
    public void FreshInstallSucceedsOnRetryAfterFailedInstallLeftTlsAndPolicyBehind() => WithHarness((system, installer, source, layout) =>
    {
        // First attempt crashes during startup and rolls back jobs, links, and staged release,
        // leaving tls/ and state/{ca-trust-record,update-policy}.json on disk just like a live failed install.
        system.DaemonCheckResults.Enqueue(new OperationCanceledException("Timed out waiting for daemon HTTPS TLS handshake on 127.0.0.1:7780."));
        system.ServiceStatuses[LaunchdJobRenderer.DaemonLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.DaemonLabel, "spawn scheduled", "exited", 1, 1, null);

        var first = installer.Install(source);
        Assert.True(first.IsFailure);
        Assert.False(File.Exists(layout.ReleaseStatePath));
        Assert.True(File.Exists(layout.CaPemPath));
        Assert.True(File.Exists(layout.LeafPemPath));
        Assert.True(File.Exists(layout.PublicCaPemPath));
        Assert.True(File.Exists(layout.CaTrustRecordPath));
        Assert.True(File.Exists(layout.UpdatePolicyPath));
        var originalCaBytes = File.ReadAllBytes(layout.CaPemPath);

        // Retry succeeds cleanly and preserves the previously generated scoped CA.
        system.ServiceStatuses[LaunchdJobRenderer.DaemonLabel] =
            new ServiceJobStatus(LaunchdJobRenderer.DaemonLabel, "running", "running", 1, null, null);
        var second = installer.Install(source);
        Assert.True(second.IsSuccess, second.IsFailure ? $"{second.Error.Code}: {second.Error.Message}" : null);
        Assert.True(File.Exists(layout.ReleaseStatePath));
        Assert.Equal(originalCaBytes, File.ReadAllBytes(layout.CaPemPath));
    });

    [Fact]
    public async Task CheckDaemonTlsKeyNamesFailingEndpointOnWrongCertificateOrUnboundPort()
    {
        var clock = new AdvancingClock();
        using var certs = ScopedRootCaGenerator.Generate(clock);
        using var leaf = certs.LeafCertificate.CopyWithPrivateKey(certs.LeafKey);
        var expectedPin = Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo()));
        var wrongPin = new string('0', 64);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            using var tls = new SslStream(client.GetStream(), false);
            try
            {
                await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = leaf,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                }, stop.Token);
            }
            catch (Exception)
            {
                // Expected when client rejects the mismatched SPKI pin.
            }
        });

        var mac = new MacSystem();
        var authError = Assert.Throws<AuthenticationException>(() =>
            mac.CheckDaemonTlsKey(InstallerLayout.DashboardHost, port, wrongPin));
        Assert.Contains($"127.0.0.1:{port}", authError.Message, StringComparison.Ordinal);
        await serverTask;

        // Confirm CheckDaemonTlsKey succeeds on IPv4 and names [::1]:<port> when IPv6 is not listening.
        var serverTask2 = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(stop.Token);
            using var tls = new SslStream(client.GetStream(), false);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = leaf,
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            }, stop.Token);
        });
        var ipv6Error = Assert.Throws<IOException>(() =>
            mac.CheckDaemonTlsKey(InstallerLayout.DashboardHost, port, expectedPin));
        Assert.Contains($"[::1]:{port}", ipv6Error.Message, StringComparison.Ordinal);
        await serverTask2;
    }

    private static void WithHarness(Action<HealthRehearsalSystem, InstallerOrchestrator, InstallerOptions, InstallerLayout> test)
    {
        var dir = Directory.CreateTempSubdirectory("sb-health-");
        try
        {
            var root = dir.FullName.StartsWith("/var/", StringComparison.Ordinal) || dir.FullName.StartsWith("/tmp/", StringComparison.Ordinal)
                ? "/private" + dir.FullName : dir.FullName;
            var sandboxRoot = root + "/sandbox";
            var layout = new InstallerLayout(sandboxRoot);
            var clock = new AdvancingClock();
            var system = new HealthRehearsalSystem(sandboxRoot, clock);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var trustRing = PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value;
            var installer = new InstallerOrchestrator(system, clock, trustRing);
            var source = CreateSignedSource(root + "/source", key, clock, "1.0.0", 1);
            test(system, installer, source, layout);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    private static InstallerOptions CreateSignedSource(string source, ECDsa key, TimeProvider clock, string version, long sequence)
    {
        Directory.CreateDirectory(source + "/bin");
        Directory.CreateDirectory(source + "/engine");
        var engine = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? MihomoReleaseCatalog.Arm64 : MihomoReleaseCatalog.X64;
        var rid = engine.RuntimeIdentifier;
        var enginePin = WriteMachO("engine/mihomo");
        var parsedVersion = ReleaseVersion.Parse(version).Value;
        var artifact = new ReleaseArtifactRecord(rid, $"switchboard-{version}-{rid}.zip", 1, new string('a', 64),
            WriteMachO("bin/switchboard-installer"), WriteMachO("bin/switchboard-root"),
            WriteMachO("bin/switchboard-daemon"), WriteMachO("bin/switchboard"),
            engine.Version, engine.ArchiveSha256Hex, enginePin,
            new FileInfo(source + "/engine/mihomo").Length);
        var doc = new ReleaseManifestDocument(1, version, parsedVersion.NaturalChannel, "1.0.0",
            clock.GetUtcNow().AddHours(-1), [artifact], ManifestSequence: sequence, ExpiresAtUtc: clock.GetUtcNow().AddDays(30));
        var bytes = JsonSerializer.SerializeToUtf8Bytes(doc, ReleaseJsonContext.Default.ReleaseManifestDocument);
        File.WriteAllBytes(source + "/release-manifest.json", bytes);
        File.WriteAllBytes(source + "/release-manifest.sig", ReleaseSignatureVerifier.SignManifestForTooling(bytes, "active", key).Value);
        return new(SourceDirectory: source);

        string WriteMachO(string relative)
        {
            var path = source + "/" + relative;
            var header = new byte[64];
            global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0, 4), 0xFEEDFACFu);
            global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4, 4),
                rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u);
            global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(12, 4), 2u);
            Encoding.UTF8.GetBytes(relative).AsSpan(0, Math.Min(relative.Length, 32)).CopyTo(header.AsSpan(32));
            File.WriteAllBytes(path, header);
            return Convert.ToHexStringLower(SHA256.HashData(header));
        }
    }

    private sealed class AdvancingClock : TimeProvider
    {
        private long _ticks;
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 16, 0, 0, 0, TimeSpan.Zero);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);
        public void Advance(TimeSpan delta) => Interlocked.Add(ref _ticks, delta.Ticks);
    }

    private sealed class HealthRehearsalSystem(string root, AdvancingClock clock) : SandboxSystem(root), ISystem
    {
        private bool _liveHealthPhase;
        internal Queue<Exception> RootCheckResults { get; } = [];
        internal Queue<Exception> DaemonCheckResults { get; } = [];
        internal Func<Exception>? AlwaysThrowOnDaemonCheck { get; set; }
        internal TimeSpan AdvanceClockPerDaemonCall { get; set; } = TimeSpan.Zero;
        internal Dictionary<string, ServiceJobStatus> ServiceStatuses { get; } = new(StringComparer.Ordinal);
        internal int RootCheckCalls { get; private set; }
        internal int DaemonCheckCalls { get; private set; }

        bool ISystem.IsSandbox => !_liveHealthPhase;

        public override void LoadServiceJob(string plistPath)
        {
            base.LoadServiceJob(plistPath);
            // Switch into live health-check retry semantics right when jobs start while keeping filesystem ops sandboxed.
            _liveHealthPhase = true;
        }

        void ISystem.UnloadServiceJob(string label, string plistPath)
        {
            _liveHealthPhase = false;
            base.UnloadServiceJob(label, plistPath);
        }

        public override void CheckRootStatus(string localSockPath)
        {
            RootCheckCalls++;
            base.CheckRootStatus(localSockPath);
            if (RootCheckResults.TryDequeue(out var ex))
            {
                throw ex;
            }
        }

        public override void CheckDaemonTlsKey(string host, int port, string expectedLeafPublicKeyHash)
        {
            DaemonCheckCalls++;
            if (AdvanceClockPerDaemonCall > TimeSpan.Zero)
            {
                clock.Advance(AdvanceClockPerDaemonCall);
            }

            base.CheckDaemonTlsKey(host, port, expectedLeafPublicKeyHash);
            if (DaemonCheckResults.TryDequeue(out var ex))
            {
                throw ex;
            }

            if (AlwaysThrowOnDaemonCheck is not null)
            {
                throw AlwaysThrowOnDaemonCheck();
            }
        }

        public override ServiceJobStatus? InspectServiceJob(string label) =>
            ServiceStatuses.TryGetValue(label, out var status) ? status : null;
    }
}
