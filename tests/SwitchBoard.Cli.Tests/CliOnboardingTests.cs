using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Composition;
using SwitchBoard.Daemon.Hosting;
using SwitchBoard.Daemon.Http;
using SwitchBoard.Installer.Tls;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Network.Domain.Engine;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Release;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Transport;
using static SwitchBoard.Transport.IpcCommandKind;
using static SwitchBoard.Transport.IpcSocketKind;

namespace SwitchBoard.Cli.Tests;

public sealed class CliOnboardingTests
{
    private const string Home = "/Users/Test User";
    private const string PublicCa = "/Library/Application Support/SwitchBoard/tls/public/ca.pem";
    private const string FeedUrl = "https://updates.example.test";
    private const string DownloadPrefix = "https://github.com/alvstw/SwitchBoard-releases/releases/download/";
    private static readonly TestClock Clock = new();
    private static readonly SecurityReply EmptyTrust = new(1, "", "SecTrustSettingsCopyCertificates: No Trust Settings were found.");

    [Fact]
    public async Task DoctorReportsHealthyServicesLivePinnedHttpsAndActionableWarnings()
    {
        using var dir = new CliDirectory();
        using var certs = ScopedRootCaGenerator.Generate(Clock);
        var caPath = dir.Root + PublicCa;
        Directory.CreateDirectory(Path.GetDirectoryName(caPath)!);
        File.WriteAllText(caPath, certs.CaCertificate.ExportCertificatePem());
        var leafDir = Path.Combine(dir.Root, "Library", "Application Support", "SwitchBoard", "tls", "leaf");
        Directory.CreateDirectory(leafDir);
        var leafPem = Path.Combine(leafDir, "leaf.pem");
        var leafKey = Path.Combine(leafDir, "leaf.key");
        File.WriteAllText(leafPem, certs.LeafCertificate.ExportCertificatePem());
        File.WriteAllText(leafKey, certs.LeafKey.ExportPkcs8PrivateKeyPem());

        var daemonOptions = new DaemonOptions
        {
            SandboxRoot = dir.Root,
            Runtime = SwitchBoardRuntimeOptions.ForSandboxRoot(dir.Root, Clock),
            HttpsPort = 0,
            LeafCertificatePath = leafPem,
            LeafPrivateKeyPath = leafKey,
        };
        await using var host = new SwitchBoardDaemonHost(daemonOptions, SwitchBoardRuntime.Create(daemonOptions.Runtime));
        var started = await host.StartAsync();
        Assert.True(started.IsSuccess, started.IsFailure ? started.Error.Message : null);

        var transport = new ScriptedTransport(req => req.Command switch
        {
            RootGetStatus => """{"enginePhase":"Stopped","guardPhase":"Open","activeRevision":0,"faultKind":"None"}""",
            EngineGetStatus => """{"enginePhase":"Stopped","revisionPhase":"Idle","guardPhase":"Open","activeRevision":0,"previousGoodRevision":0,"enginePid":null,"droppedPacketCount":0,"engineGeneration":0,"faultKind":"None","healthPhase":"Stopped","recoveryMode":"Watch","recoveryPhase":"Idle","circuitTripped":false,"trafficMode":null,"guardMode":null,"supervisorReachable":true,"engineVersion":null}""",
            MachineTamperingGet => HttpProjection.Json(new MachineTamperingDto(
                "Unapproved", Clock.GetUtcNow(), new string('a', 64), null, null, "NoBaseline", 0, [])),
            UpdateGetStatus => HttpProjection.Json(new UpdateStatusDto(
                "Alpha", "DownloadAndNotify", FeedUrl, "1.0.0-alpha.3", "1.0.0-alpha.4", "Alpha",
                true, true, "Simplified install", 5, Clock.GetUtcNow().AddDays(1), Clock.GetUtcNow(), null)),
            _ => "{}",
        });

        var caTrust = new UserKeychainTrustOperations((_, _, _) => Task.FromResult(EmptyTrust), () => 501, Home);
        var app = new SwitchBoardCliApp(transport, Clock, caTrust);

        var plain = await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "doctor", "--port", host.BoundHttpsPort.ToString());
        var text = plain.Success();
        Assert.Contains("[PASS] root", text);
        Assert.Contains("[PASS] daemon", text);
        Assert.Contains("[PASS] https", text);
        Assert.Contains("TLS verified against local CA", text);
        Assert.Contains("[WARN] ca-trust", text);
        Assert.Contains("[WARN] tampering", text);
        Assert.Contains("[WARN] updates", text);
        Assert.Contains("switchboard upgrade", text);
        Assert.Contains("Overall: healthy", text);

        var json = (await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "--json", "doctor", "--port", host.BoundHttpsPort.ToString())).Json();
        Assert.True(json.GetProperty("healthy").GetBoolean());
        Assert.Equal(6, json.GetProperty("checks").GetArrayLength());

        // When Root is unreachable, doctor exits 1 and marks unhealthy.
        var brokenTransport = new ScriptedTransport(req => req.Command == RootGetStatus
            ? throw new IOException("unreachable")
            : "{}");
        var brokenApp = new SwitchBoardCliApp(brokenTransport, Clock, caTrust, httpsProbe: (_, _, _, _) =>
            Task.FromResult(new DoctorCheckDto("https", "Fail", "connection refused")));
        var degraded = await CliResult.RunAsync(brokenApp, "--sandbox-root", dir.Root, "doctor");
        Assert.Equal(1, degraded.ExitCode);
        Assert.Contains("[FAIL] root", degraded.Output);
        Assert.Contains("Overall: unhealthy", degraded.Output);
    }

    [Fact]
    public async Task DoctorDecodesNumericRootStatusEnumsForHealthyFaultedAndEveryDefinedValue()
    {
        using var dir = new CliDirectory();
        var camelCase = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
        var caTrust = new UserKeychainTrustOperations((_, _, _) => Task.FromResult(EmptyTrust), () => 501, Home);
        static Task<DoctorCheckDto> OkHttps(string? _, int __, TimeProvider ___, CancellationToken ____) =>
            Task.FromResult(new DoctorCheckDto("https", "Pass", "OK"));

        static string SerializeStatus(EnginePhase engine, GuardPhase guard, EngineFaultKind fault, long revision,
            JsonSerializerOptions options) =>
            JsonSerializer.Serialize(new RootStatusResponse(engine, ConfigRevisionPhase.Committed, guard,
                revision, 0, 1234, 0, 1, 1, 1, null, null, null, fault, null), options);

        var healthyPayload = SerializeStatus(EnginePhase.Running, GuardPhase.GuardTunnelActive, EngineFaultKind.None, 1, camelCase);
        Assert.Contains("\"enginePhase\":4", healthyPayload);
        Assert.Contains("\"guardPhase\":3", healthyPayload);
        Assert.Contains("\"faultKind\":0", healthyPayload);

        var healthyRunner = new DoctorRunner(
            (_, socket, command, _, _) => Task.FromResult(command switch
            {
                RootGetStatus when socket == RootLocal => Result.Success(healthyPayload),
                _ => Result.Failure<string>(new UnavailableError("offline")),
            }),
            caTrust, Clock, OkHttps);
        var healthyReport = await healthyRunner.RunAsync(dir.Root, 7780, CancellationToken.None);
        var healthyRoot = Assert.Single(healthyReport.Checks, c => c.Name == "root");
        Assert.Equal("Pass", healthyRoot.Status);
        Assert.Equal("Reachable (engine Running, guard GuardTunnelActive, active revision 1).", healthyRoot.Detail);

        var faultedPayload = SerializeStatus(EnginePhase.Faulted, GuardPhase.HoldingOnFault, EngineFaultKind.BinaryIntegrityFault, 2, camelCase);
        var faultedRunner = new DoctorRunner(
            (_, _, command, _, _) => Task.FromResult(command == RootGetStatus
                ? Result.Success(faultedPayload)
                : Result.Failure<string>(new UnavailableError("offline"))),
            caTrust, Clock, OkHttps);
        var faultedReport = await faultedRunner.RunAsync(dir.Root, 7780, CancellationToken.None);
        var faultedRoot = Assert.Single(faultedReport.Checks, c => c.Name == "root");
        Assert.Equal("Pass", faultedRoot.Status);
        Assert.Equal("Reachable (engine Faulted, guard HoldingOnFault, active revision 2, fault BinaryIntegrityFault).", faultedRoot.Detail);

        foreach (var engine in Enum.GetValues<EnginePhase>())
        {
            var payload = SerializeStatus(engine, GuardPhase.Open, EngineFaultKind.None, 1, camelCase);
            var runner = new DoctorRunner((_, _, _, _, _) => Task.FromResult(Result.Success(payload)), caTrust, Clock, OkHttps);
            var root = Assert.Single((await runner.RunAsync(dir.Root, 7780, CancellationToken.None)).Checks, c => c.Name == "root");
            Assert.Contains($"engine {engine},", root.Detail);
        }

        foreach (var guard in Enum.GetValues<GuardPhase>())
        {
            var payload = SerializeStatus(EnginePhase.Stopped, guard, EngineFaultKind.None, 1, camelCase);
            var runner = new DoctorRunner((_, _, _, _, _) => Task.FromResult(Result.Success(payload)), caTrust, Clock, OkHttps);
            var root = Assert.Single((await runner.RunAsync(dir.Root, 7780, CancellationToken.None)).Checks, c => c.Name == "root");
            Assert.Contains($"guard {guard},", root.Detail);
        }

        foreach (var fault in Enum.GetValues<EngineFaultKind>())
        {
            var payload = SerializeStatus(EnginePhase.Stopped, GuardPhase.Open, fault, 1, camelCase);
            var runner = new DoctorRunner((_, _, _, _, _) => Task.FromResult(Result.Success(payload)), caTrust, Clock, OkHttps);
            var root = Assert.Single((await runner.RunAsync(dir.Root, 7780, CancellationToken.None)).Checks, c => c.Name == "root");
            if (fault == EngineFaultKind.None)
            {
                Assert.DoesNotContain("fault ", root.Detail);
            }
            else
            {
                Assert.Contains($"fault {fault}", root.Detail);
            }
        }

        // Negative cases: malformed/unexpected values must never throw or echo untrusted strings.
        string[] edgePayloads =
        [
            """{}""",
            """{"enginePhase":null,"guardPhase":null,"faultKind":null,"activeRevision":null}""",
            """{"enginePhase":-1,"guardPhase":999,"faultKind":42,"activeRevision":"1"}""",
            """{"enginePhase":4.5,"guardPhase":999999999999,"faultKind":{},"activeRevision":true}""",
            """{"enginePhase":"Injected\nValue","guardPhase":"ArbitraryText","faultKind":"Bad\u001b[31m","activeRevision":[]}""",
        ];
        foreach (var payload in edgePayloads)
        {
            var runner = new DoctorRunner((_, _, _, _, _) => Task.FromResult(Result.Success(payload)), caTrust, Clock, OkHttps);
            var root = Assert.Single((await runner.RunAsync(dir.Root, 7780, CancellationToken.None)).Checks, c => c.Name == "root");
            Assert.Equal("Pass", root.Status);
            Assert.Contains("engine Unknown, guard Unknown, active revision 0", root.Detail);
            Assert.DoesNotContain("Injected", root.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("ArbitraryText", root.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("Bad", root.Detail, StringComparison.Ordinal);
            Assert.DoesNotContain("\u001b", root.Detail, StringComparison.Ordinal);
        }

        var arrayRunner = new DoctorRunner((_, _, _, _, _) => Task.FromResult(Result.Success("[]")), caTrust, Clock, OkHttps);
        var arrayRoot = Assert.Single((await arrayRunner.RunAsync(dir.Root, 7780, CancellationToken.None)).Checks, c => c.Name == "root");
        Assert.Equal("Fail", arrayRoot.Status);
    }

    [Fact]
    public async Task UiAutoTrustsLocalCaWhenUntrustedAndRespectsNoTrustOptOut()
    {
        using var dir = new CliDirectory();
        using var certs = ScopedRootCaGenerator.Generate(Clock);
        var caPath = dir.Root + PublicCa;
        Directory.CreateDirectory(Path.GetDirectoryName(caPath)!);
        File.WriteAllText(caPath, certs.CaCertificate.ExportCertificatePem());
        var hash = certs.CaCertificate.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();
        var listing = new SecurityReply(0, $"SHA-256 hash: {hash.ToUpperInvariant()}\n");
        var trustedDump = new SecurityReply(0, $"Number of trusted certs = 1\nCert 0: SwitchBoard Local Root CA\n");

        var securityCalls = new List<string[]>();
        var userTrusted = false;
        var caTrust = new UserKeychainTrustOperations((_, _, args) =>
        {
            securityCalls.Add(args);
            if (args[0] == "add-trusted-cert")
            {
                userTrusted = true;
                return Task.FromResult(new SecurityReply(0));
            }

            if (args is ["dump-trust-settings", "-d"]) return Task.FromResult(EmptyTrust);
            if (args is ["dump-trust-settings"]) return Task.FromResult(userTrusted ? trustedDump : EmptyTrust);
            if (args[0] == "find-certificate") return Task.FromResult(userTrusted ? listing : new SecurityReply(0));
            return Task.FromResult(new SecurityReply(0));
        }, () => 501, Home);

        var opened = new List<string>();
        var transport = new ScriptedTransport(_ => """{"nonce":"aZ_09-token","expiresAtUtc":"2026-12-01T00:05:00Z"}""");
        var app = new SwitchBoardCliApp(
            transport, Clock, caTrust,
            browserOpener: (url, _, _) => { opened.Add(url); return Task.FromResult(0); },
            isInteractive: _ => true);

        // First call with --no-trust must NOT invoke security at all.
        var skipped = await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "ui", "--no-trust");
        Assert.Equal("https://switchboard.localhost:7780/#nonce=aZ_09-token\n", skipped.Success());
        Assert.Empty(securityCalls);
        Assert.Single(opened);

        // Second call without --no-trust detects untrusted CA and automatically runs add-trusted-cert before opening browser.
        var auto = await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "ui");
        Assert.Equal(0, auto.ExitCode);
        Assert.Equal("https://switchboard.localhost:7780/#nonce=aZ_09-token\n", auto.Output);
        Assert.Contains(securityCalls, args => args[0] == "add-trusted-cert");
        Assert.Contains("Trusted SwitchBoard local CA", auto.Error);
        Assert.Equal(2, opened.Count);

        // Third call sees CA is already trusted and never calls add-trusted-cert again.
        securityCalls.Clear();
        var already = await CliResult.RunAsync(app, "--sandbox-root", dir.Root, "ui");
        Assert.Equal("https://switchboard.localhost:7780/#nonce=aZ_09-token\n", already.Success());
        Assert.DoesNotContain(securityCalls, args => args[0] == "add-trusted-cert");
        Assert.Empty(already.Error);

        // A stale System trust entry matching only the CN without this CA's SHA-256 in System.keychain
        // must be treated as Untrusted so 'switchboard ui' trusts the current CA in the user keychain.
        var staleCalls = new List<string[]>();
        var staleUserTrusted = false;
        var staleCaTrust = new UserKeychainTrustOperations((_, _, args) =>
        {
            staleCalls.Add(args);
            if (args[0] == "add-trusted-cert")
            {
                staleUserTrusted = true;
                return Task.FromResult(new SecurityReply(0));
            }

            if (args is ["dump-trust-settings", "-d"]) return Task.FromResult(trustedDump);
            if (args is ["dump-trust-settings"]) return Task.FromResult(staleUserTrusted ? trustedDump : EmptyTrust);
            if (args[0] == "find-certificate" && args[^1] == "/Library/Keychains/System.keychain")
                return Task.FromResult(new SecurityReply(0, $"SHA-256 hash: {new string('0', 64)}\n"));
            if (args[0] == "find-certificate")
                return Task.FromResult(staleUserTrusted ? listing : new SecurityReply(0));
            return Task.FromResult(new SecurityReply(0));
        }, () => 501, Home);
        var staleApp = new SwitchBoardCliApp(
            transport, Clock, staleCaTrust,
            browserOpener: (url, _, _) => { opened.Add(url); return Task.FromResult(0); },
            isInteractive: _ => true);
        var staleStatus = await staleCaTrust.CheckTrustAsync(dir.Root, Clock, CancellationToken.None);
        Assert.False(staleStatus.Trusted);
        Assert.Equal("Untrusted", staleStatus.Scope);
        var staleUi = await CliResult.RunAsync(staleApp, "--sandbox-root", dir.Root, "ui");
        Assert.Equal(0, staleUi.ExitCode);
        Assert.Contains(staleCalls, args => args[0] == "add-trusted-cert");
    }

    [Fact]
    public async Task InteractiveTamperingApproveScansConfirmsAndPinsOnRootWhileDeclineMakesNoChange()
    {
        var digest = new string('a', 64);
        var baselineId = Guid.Parse("019aa718-d000-7000-8000-000000000456");
        var scanDto = new MachineTamperingDto(
            "Unapproved", Clock.GetUtcNow(), digest, null, null, "NoBaseline", 0,
            [
                new WatchedSetComparisonDto(WatchedSet.LaunchItems, SetState.NotApproved, "test", Clock.GetUtcNow(),
                    true, "27", null, null, null, null, 3, false, []),
            ]);
        var scanJson = HttpProjection.Json(scanDto);
        var prepJson = HttpProjection.Json(new PreparedBaselineApprovalDto(baselineId, digest, digest, 1, Clock.GetUtcNow()));

        // 1. Declining the prompt scans only and sends zero mutations.
        var declineTransport = new ScriptedTransport(req => req.Command switch
        {
            MachineTamperingScan => scanJson,
            _ => throw new InvalidOperationException($"Unexpected command {req.Command}"),
        });
        var declineApp = new SwitchBoardCliApp(declineTransport, Clock, null, stdin: new StringReader("n\n"));
        var declined = await CliResult.RunAsync(declineApp, "machine", "tampering", "approve");
        Assert.Equal(1, declined.ExitCode);
        Assert.Contains(digest, declined.Output);
        Assert.Contains("LaunchItems", declined.Output);
        Assert.Contains("Approval cancelled.", declined.Error);
        Assert.Single(declineTransport.Calls);

        // 2. Confirming with 'y' prepares approval in Daemon and pins exact seen digest on Root.
        var acceptTransport = new ScriptedTransport(req => req.Command switch
        {
            MachineTamperingScan => scanJson,
            MachineTamperingApprove => prepJson,
            AnchorApproveBaselineDigest => "{}",
            _ => throw new InvalidOperationException($"Unexpected command {req.Command}"),
        });
        var acceptApp = new SwitchBoardCliApp(acceptTransport, Clock, null, stdin: new StringReader("y\n"));
        var accepted = await CliResult.RunAsync(acceptApp, "machine", "tampering", "approve");
        var output = accepted.Success();
        Assert.Contains($"Baseline {baselineId:D}", output);
        Assert.Contains($"Root-pinned anchor {digest}", output);
        Assert.Equal([MachineTamperingScan, MachineTamperingApprove, AnchorApproveBaselineDigest],
            acceptTransport.Calls.Select(c => c.Request.Command).ToArray());

        // 3. --json without --seen-digest is refused with exit code 2 even if stdin is supplied.
        var jsonRefused = await CliResult.RunAsync(acceptApp, "--json", "machine", "tampering", "approve");
        jsonRefused.AssertFailure(2, "Provide --seen-digest with 64 hexadecimal characters.");

        // 4. Incomplete scan (NotRead set) refuses before prompting.
        var incompleteScan = scanDto with
        {
            Sets = [scanDto.Sets[0] with { State = SetState.NotRead, NotReadReason = "Refused" }],
        };
        var incompleteTransport = new ScriptedTransport(_ => HttpProjection.Json(incompleteScan));
        var incompleteApp = new SwitchBoardCliApp(incompleteTransport, Clock, null, stdin: new StringReader("y\n"));
        var incomplete = await CliResult.RunAsync(incompleteApp, "machine", "tampering", "approve");
        Assert.Equal(1, incomplete.ExitCode);
        Assert.Contains("unreadable watched set(s): LaunchItems", incomplete.Error);
    }

    [Fact]
    public async Task ConfigImportApplyWithStartSendsEngineStartAndSurfacesStartFailureClearly()
    {
        using var dir = new CliDirectory();
        var configPath = Path.Combine(dir.Root, "legacy.yaml");
        File.WriteAllText(configPath, "mode: rule\nrules:\n  - MATCH,DIRECT\n");

        var runningTransport = new ScriptedTransport(req => req.Command switch
        {
            ConfigImportApply => """{"operationId":"019aa718-d000-7000-8000-000000000999","candidateRevision":1,"activeRevision":1,"outcome":"Committed","requiresRestart":false,"detail":null,"warnings":[]}""",
            EngineGetStatus => """{"enginePhase":"Running","revisionPhase":"Committed","guardPhase":"Open","activeRevision":1,"previousGoodRevision":0,"enginePid":123,"droppedPacketCount":0,"engineGeneration":1,"faultKind":"None","healthPhase":"Off","recoveryMode":"Off","recoveryPhase":"Disabled","circuitTripped":false,"trafficMode":null,"guardMode":null,"supervisorReachable":true,"engineVersion":null}""",
            _ => throw new InvalidOperationException($"Unexpected command {req.Command}"),
        });
        var runningApp = new SwitchBoardCliApp(runningTransport, Clock);
        var running = await CliResult.RunAsync(runningApp, "network", "config", "import", configPath, "--apply", "--start");
        Assert.Contains("Engine running.", running.Success());
        Assert.Equal([ConfigImportApply, EngineGetStatus], runningTransport.Calls.Select(c => c.Request.Command).ToArray());

        var okTransport = new ScriptedTransport(req => req.Command switch
        {
            ConfigImportApply => """{"operationId":"019aa718-d000-7000-8000-000000000999","candidateRevision":1,"activeRevision":1,"outcome":"Committed","requiresRestart":false,"detail":null,"warnings":[]}""",
            EngineGetStatus => """{"enginePhase":"Stopped","revisionPhase":"Committed","guardPhase":"Open","activeRevision":1,"previousGoodRevision":0,"enginePid":null,"droppedPacketCount":0,"engineGeneration":1,"faultKind":"None","healthPhase":"Off","recoveryMode":"Off","recoveryPhase":"Disabled","circuitTripped":false,"trafficMode":null,"guardMode":null,"supervisorReachable":true,"engineVersion":null}""",
            EngineStart => "{}",
            _ => throw new InvalidOperationException(),
        });
        var okApp = new SwitchBoardCliApp(okTransport, Clock);
        var ok = await CliResult.RunAsync(okApp, "network", "config", "import", configPath, "--apply", "--start");
        Assert.Contains("Engine started.", ok.Success());
        Assert.Equal([ConfigImportApply, EngineGetStatus, EngineStart], okTransport.Calls.Select(c => c.Request.Command).ToArray());

        var startFailTransport = new ScriptedTransport(req => req.Command switch
        {
            ConfigImportApply => """{"operationId":"019aa718-d000-7000-8000-000000000999","candidateRevision":1,"activeRevision":1,"outcome":"Committed","requiresRestart":false,"detail":null,"warnings":[]}""",
            EngineGetStatus => """{"enginePhase":"Stopped","revisionPhase":"Committed","guardPhase":"Open","activeRevision":1,"previousGoodRevision":0,"enginePid":null,"droppedPacketCount":0,"engineGeneration":1,"faultKind":"None","healthPhase":"Off","recoveryMode":"Off","recoveryPhase":"Disabled","circuitTripped":false,"trafficMode":null,"guardMode":null,"supervisorReachable":true,"engineVersion":null}""",
            EngineStart => null,
            _ => throw new InvalidOperationException(),
        }, errorForNull: new(ErrorCode.Unavailable, "Engine failed to start."));
        var failApp = new SwitchBoardCliApp(startFailTransport, Clock);
        var fail = await CliResult.RunAsync(failApp, "network", "config", "import", configPath, "--apply", "--start");
        Assert.Equal(1, fail.ExitCode);
        Assert.Contains("Configuration was imported and applied, but the engine failed to start", fail.Error);

        // Non-Committed outcomes must never send EngineGetStatus or EngineStart and must exit 1.
        foreach (var nonCommitted in new[]
        {
            """{"operationId":"019aa718-d000-7000-8000-000000000999","candidateRevision":1,"activeRevision":0,"outcome":"RollbackFailed","requiresRestart":false,"detail":"rollback error","warnings":[]}""",
            """{"operationId":"019aa718-d000-7000-8000-000000000999","candidateRevision":1,"activeRevision":0,"outcome":"Pending","requiresRestart":false,"detail":"still applying","warnings":[]}""",
            "{}",
        })
        {
            var nonCommitTransport = new ScriptedTransport(req => req.Command switch
            {
                ConfigImportApply => nonCommitted,
                _ => throw new InvalidOperationException($"EngineStart must not run for {nonCommitted}"),
            });
            var nonCommitApp = new SwitchBoardCliApp(nonCommitTransport, Clock);
            var res = await CliResult.RunAsync(nonCommitApp, "network", "config", "import", configPath, "--apply", "--start");
            Assert.Equal(1, res.ExitCode);
            Assert.Single(nonCommitTransport.Calls);
        }
    }

    [Fact]
    public async Task UpdateDownloadVerifiesSignedChannelOuterHashAndInnerBundleAndRejectsTamperingOrRoot()
    {
        using var dir = new CliDirectory();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ring = PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value;
        var rid = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64";

        var bundleArtifact = BuildBundleArtifact(rid);
        var bundleDoc = new BundleManifestDocument(2, "1.0.0-alpha.4", ReleaseChannel.Alpha, "1.0.0-alpha.3",
            Clock.GetUtcNow().AddMinutes(-5), bundleArtifact, "Simplified setup", 12);
        var bundleJson = JsonSerializer.SerializeToUtf8Bytes(bundleDoc, ReleaseJsonContext.Default.BundleManifestDocument);
        var bundleSig = ReleaseSignatureVerifier.SignManifestForTooling(bundleJson, "active", key).Value;
        var validZip = BuildReleaseZip($"switchboard-1.0.0-alpha.4-{rid}/", bundleJson, bundleSig);
        var validZipSha = Convert.ToHexStringLower(SHA256.HashData(validZip));

        var zipName = $"switchboard-1.0.0-alpha.4-{rid}.zip";
        var downloadUrl = $"{DownloadPrefix}v1.0.0-alpha.4/{zipName}";
        var channelDoc = new ChannelManifestDocument(2, "1.0.0-alpha.4", ReleaseChannel.Alpha, "1.0.0-alpha.3",
            Clock.GetUtcNow().AddMinutes(-5), 12, Clock.GetUtcNow().AddHours(24),
            [new ChannelArtifactRecord(zipName, validZip.Length, validZipSha, downloadUrl, bundleArtifact)],
            "Simplified setup");
        var channelJson = JsonSerializer.SerializeToUtf8Bytes(channelDoc, ReleaseJsonContext.Default.ChannelManifestDocument);
        var channelSig = ReleaseSignatureVerifier.SignManifestForTooling(channelJson, "active", key).Value;

        var http = new MockUpdateHttpHandler(channelJson, channelSig, downloadUrl, validZip);
        var daemonStatus = new ScriptedTransport(_ => HttpProjection.Json(
            new UpdateStatusDto("Alpha", "DownloadAndNotify", FeedUrl, "1.0.0-alpha.3", null, null, false, false, null, null, null, null, null)));

        var outDir = Path.Combine(dir.Root, "downloads");
        var downloader = new UpdateDownloader(() => 501, dir.Root, rid, ring, http, DownloadPrefix);
        var app = new SwitchBoardCliApp(daemonStatus, Clock, null, updateDownloader: downloader);

        // 1. Happy path verifies channel manifest, downloads zip, checks SHA-256 + inner BundleManifest, writes 0700/0600.
        var ok = await CliResult.RunAsync(app, "update", "download", "--output", outDir);
        var text = ok.Success();
        var expectedPath = Path.Combine(outDir, zipName);
        Assert.Contains("Verified SwitchBoard 1.0.0-alpha.4 (Alpha", text);
        Assert.Contains(validZipSha, text);
        Assert.Contains($"sudo switchboard-installer upgrade '{expectedPath}'", text);
        Assert.True(File.Exists(expectedPath));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(outDir));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(expectedPath));

        // 2. Alias 'platform update download --json' works identically.
        var jsonOut = (await CliResult.RunAsync(app, "--json", "platform", "update", "download", "--output", outDir)).Json();
        Assert.Equal("1.0.0-alpha.4", jsonOut.GetProperty("version").GetString());
        Assert.Equal(validZipSha, jsonOut.GetProperty("zipSha256Hex").GetString());

        // 3. Running as root (uid == 0) is refused before any network request.
        var rootDownloader = new UpdateDownloader(() => 0, dir.Root, rid, ring, http, DownloadPrefix);
        var rootApp = new SwitchBoardCliApp(daemonStatus, Clock, null, updateDownloader: rootDownloader);
        (await CliResult.RunAsync(rootApp, "update", "download", "--output", outDir))
            .AssertFailure(1, "Run switchboard update download as your normal macOS user, not with sudo.");

        // 4. Tampered archive bytes fail SHA-256 verification and leave no temp file behind.
        var tamperedZip = validZip.ToArray();
        tamperedZip[^1] ^= 0xFF;
        var tamperedHttp = new MockUpdateHttpHandler(channelJson, channelSig, downloadUrl, tamperedZip);
        var tamperedDir = Path.Combine(dir.Root, "tampered");
        var tamperedApp = new SwitchBoardCliApp(daemonStatus, Clock, null,
            updateDownloader: new UpdateDownloader(() => 501, dir.Root, rid, ring, tamperedHttp, DownloadPrefix));
        var tamperedResult = await CliResult.RunAsync(tamperedApp, "update", "download", "--output", tamperedDir);
        Assert.Equal(1, tamperedResult.ExitCode);
        Assert.Contains("SHA-256 digest does not match", tamperedResult.Error);
        Assert.Empty(Directory.EnumerateFiles(tamperedDir));

        // 5. Private redirect target is blocked by SSRF guard before following redirect.
        var ssrfHttp = new MockUpdateHttpHandler(channelJson, channelSig, downloadUrl, validZip)
        {
            RedirectDownloadTo = new Uri("https://127.0.0.1/evil.zip"),
        };
        var ssrfApp = new SwitchBoardCliApp(daemonStatus, Clock, null,
            updateDownloader: new UpdateDownloader(() => 501, dir.Root, rid, ring, ssrfHttp, DownloadPrefix));
        var ssrfResult = await CliResult.RunAsync(ssrfApp, "update", "download", "--output", tamperedDir);
        Assert.Equal(1, ssrfResult.ExitCode);
        Assert.Contains("not permitted", ssrfResult.Error);

        // 6. Requesting Stable channel when feed serves Alpha manifest fails channel eligibility.
        var mismatchApp = new SwitchBoardCliApp(daemonStatus, Clock, null, updateDownloader: downloader);
        var mismatch = await CliResult.RunAsync(mismatchApp, "update", "download", "--channel", "Stable", "--output", tamperedDir);
        Assert.Equal(1, mismatch.ExitCode);
        Assert.Contains("not eligible", mismatch.Error);

        // 7. Dangling symlink at destination archive path is refused without following or replacing it.
        var symlinkDir = Path.Combine(dir.Root, "dangling");
        Directory.CreateDirectory(symlinkDir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var danglingTarget = Path.Combine(symlinkDir, zipName);
        File.CreateSymbolicLink(danglingTarget, Path.Combine(dir.Root, "nonexistent-target"));
        var danglingRes = await CliResult.RunAsync(app, "update", "download", "--output", symlinkDir);
        Assert.Equal(1, danglingRes.ExitCode);
        Assert.Contains("symlink", danglingRes.Error, StringComparison.OrdinalIgnoreCase);
        Assert.NotNull(new FileInfo(danglingTarget).LinkTarget);

        // 8. Group-writable --output directory is refused before contacting the feed.
        var sharedDir = Path.Combine(dir.Root, "group-writable");
        Directory.CreateDirectory(sharedDir);
        File.SetUnixFileMode(sharedDir,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute);
        var sharedRes = await CliResult.RunAsync(app, "update", "download", "--output", sharedDir);
        Assert.Equal(1, sharedRes.ExitCode);
        Assert.Contains("group- or world-writable", sharedRes.Error);
    }

    private static BundleArtifactRecord BuildBundleArtifact(string rid)
    {
        var pin = new string('a', 64);
        return new BundleArtifactRecord(rid, pin, pin, pin, pin, "v1.19.35", new string('f', 64), pin, 1024);
    }

    private static byte[] BuildReleaseZip(string prefix, byte[] manifestJson, byte[] manifestSig)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using (var s = archive.CreateEntry(prefix + BundleManifest.FileName).Open()) s.Write(manifestJson);
            using (var s = archive.CreateEntry(prefix + BundleManifest.SignatureFileName).Open()) s.Write(manifestSig);
        }

        return ms.ToArray();
    }

    private sealed class ScriptedTransport(Func<IpcRequestFrame, string?> responder, IpcErrorDto? errorForNull = null) : IIpcTransport
    {
        public List<(IpcSocketKind Socket, string Path, IpcRequestFrame Request)> Calls { get; } = [];

        public Task<Result<IpcResponseFrame>> SendAsync(IpcSocketKind socket, string socketPath,
            IpcRequestFrame request, CancellationToken ct = default)
        {
            Calls.Add((socket, socketPath, request));
            var payload = responder(request);
            if (payload is null && errorForNull is not null)
            {
                return Task.FromResult<Result<IpcResponseFrame>>(new IpcResponseFrame(
                    request.ProtocolVersion, request.RequestId, false, null, errorForNull));
            }

            return Task.FromResult<Result<IpcResponseFrame>>(new IpcResponseFrame(
                request.ProtocolVersion, request.RequestId, true, payload ?? "{}"));
        }
    }

    private sealed class MockUpdateHttpHandler(byte[] channelJson, byte[] channelSig, string downloadUrl, byte[] zipBytes)
        : HttpMessageHandler
    {
        public Uri? RedirectDownloadTo { get; init; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri!.AbsoluteUri;
            if (url.EndsWith(".json", StringComparison.Ordinal))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(channelJson) });
            if (url.EndsWith(".sig", StringComparison.Ordinal))
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(channelSig) });
            if (url == downloadUrl)
            {
                if (RedirectDownloadTo is not null)
                {
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Found)
                    {
                        Headers = { Location = RedirectDownloadTo },
                    });
                }

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(zipBytes) });
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }
}
