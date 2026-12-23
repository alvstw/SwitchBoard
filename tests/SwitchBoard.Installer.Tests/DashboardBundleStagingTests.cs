using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: INV-SIGNED-RELEASES
public sealed class DashboardBundleStagingTests
{
    private const string Version = "1.1.0";
    private const string Index = "dashboard/index.html";
    private const string Script = "dashboard/assets/app.js";
    private const string Font = "dashboard/assets/space-grotesk-latin.woff2";
    private static readonly FixedTimeProvider Clock = new();
    private static readonly ReleaseAssetRecord[] Assets = [Asset(Index), Asset(Script), Asset(Font)];

    [Fact]
    public void OptionalAssetsRoundTripWithoutChangingOlderManifestBytes()
    {
        var original = Manifest(null);
        Assert.DoesNotContain("dashboardAssets", Encoding.UTF8.GetString(original));
        var parsed = BundleManifest.ParseAndValidate(original).Value;
        Assert.Null(parsed.Artifact.DashboardAssets);
        Assert.Equal(original, JsonSerializer.SerializeToUtf8Bytes(parsed.Document, ReleaseJsonContext.Default.BundleManifestDocument));

        var signed = BundleManifest.ParseAndValidate(Manifest(Assets)).Value;
        Assert.Equal(Assets, signed.Artifact.DashboardAssets);
    }

    [Fact]
    public void OnlyTheStaticExtensionsAndBoundedDistinctPathsAreAccepted()
    {
        string[] extensions = ["html", "js", "mjs", "css", "svg", "png", "ico", "woff2", "json", "txt"];
        var files = extensions.Select(extension => Asset($"dashboard/assets/styles/app-1_A.{extension}"));
        Assert.True(BundleManifest.ParseAndValidate(Manifest([Asset(Index), .. files])).IsSuccess);

        var entries = Enumerable.Range(1, 255).Select(i => Asset($"dashboard/{i}.js")).ToArray();
        Assert.True(BundleManifest.ParseAndValidate(Manifest([Asset(Index), .. entries])).IsSuccess);
        Reject([Asset(Index), .. entries, Asset(Script)]);
        Reject([]);
        Reject([Asset(Script)]);
        Reject([Asset(Index), Asset(Index) with { SizeBytes = 1 }]);
        Reject([Asset(Index), null!]);
        Reject([Asset(Index) with { Sha256Hex = new string('A', 64) }]);
        Reject([Asset(Index) with { Sha256Hex = "bad" }]);
        Reject([Asset(Index) with { SizeBytes = 0 }]);
        Reject([Asset(Index) with { SizeBytes = 8 * 1024 * 1024 + 1 }]);
        Assert.True(BundleManifest.ParseAndValidate(Manifest([Asset(Index) with { SizeBytes = 8 * 1024 * 1024 }])).IsSuccess);
    }

    [Theory]
    [InlineData("dashboard/../bin/evil.js")]
    [InlineData("dashboard/assets/./evil.js")]
    [InlineData("dashboard/.hidden/evil.js")]
    [InlineData("dashboard/assets/.evil.js")]
    [InlineData("dashboard/evil.sh")]
    [InlineData("dashboard/app.js.map")]
    [InlineData("dashboard/app.JS")]
    [InlineData("dashboard/app")]
    [InlineData("dashboard//app.js")]
    [InlineData("dashboard/assets\\app.js")]
    [InlineData("dashboard/%2e%2e/app.js")]
    [InlineData("dashboard/ app.js")]
    [InlineData("dashboard/app.js ")]
    [InlineData("dashboard/á.js")]
    [InlineData("dashboard/\napp.js")]
    [InlineData("/dashboard/app.js")]
    [InlineData("Dashboard/app.js")]
    [InlineData("bin/app.js")]
    public void RejectsUnsafeOrUnsupportedPaths(string path) => Reject([Asset(Index), Asset(path)]);

    [Fact]
    public void RejectsMixedCaseDashboardDirectoryPrefixesBeforeStaging()
    {
        Reject([Asset(Index), Asset("dashboard/Assets/a.js"), Asset("dashboard/assets/b.js")]);
        Reject([Asset(Index), Asset("dashboard/a/Sub/x.js"), Asset("dashboard/a/sub/y.js")]);
    }

    [Fact]
    public void InstallsOnlySignedAssetsWithPublicModesAndVerifiesTheSavedPins()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        File.WriteAllText(bundle.Source + "/dashboard/injected.js", "extra");
        Success(installer.Install(bundle.Options));
        var publish = Assert.Single(bundle.Files.Operations, op =>
            op.StartsWith("PublishStagedReleaseExclusive ", StringComparison.Ordinal) &&
            op.EndsWith(" -> " + Version, StringComparison.Ordinal));
        var stagedRoot = publish["PublishStagedReleaseExclusive ".Length..^(" -> " + Version).Length];

        foreach (var directory in new[] { "dashboard", "dashboard/assets" })
        {
            var path = bundle.Release + "/" + directory;
            Assert.Equal((UnixFileMode)493, File.GetUnixFileMode(path));
            Assert.Contains($"EnsureDirectory 755 root:wheel {stagedRoot}/{directory}", bundle.Files.Operations);
        }

        foreach (var asset in Assets)
        {
            var path = bundle.Release + "/" + asset.RelativePath;
            Assert.Equal(Content(asset.RelativePath), File.ReadAllBytes(path));
            Assert.Equal((UnixFileMode)420, File.GetUnixFileMode(path));
            Assert.Contains($"PlaceFileExclusively 644 root:wheel {stagedRoot}/{asset.RelativePath}", bundle.Files.Operations);
        }

        Assert.False(File.Exists(bundle.Release + "/dashboard/injected.js"));
        Assert.Equal(Assets, bundle.Current.Artifact.DashboardAssets);
        bundle.Staging.VerifyInstalled(bundle.Current, requireCurrentCatalog: true);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RefusesChangedSourceDigestOrSignedSizeBeforePlacementAndRemovesStaging(bool changeDigest)
    {
        using var bundle = new Bundle();
        var entries = Assets.ToArray();
        if (!changeDigest)
        {
            entries[1] = entries[1] with { SizeBytes = entries[1].SizeBytes + 1 };
        }

        var installer = bundle.Sign(entries);
        if (changeDigest)
        {
            File.WriteAllBytes(bundle.Source + "/" + Script, new byte[entries[1].SizeBytes]);
        }

        Assert.IsType<SecurityViolationError>(installer.Install(bundle.Options).Error);
        Assert.DoesNotContain(bundle.Files.Operations, op =>
            (op.StartsWith("PlaceFileExclusively 644 root:wheel ", StringComparison.Ordinal) ||
             op.StartsWith("PlaceFileAtomically 644 root:wheel ", StringComparison.Ordinal)) &&
            op.EndsWith("/" + Script, StringComparison.Ordinal));
        Assert.False(Directory.Exists(bundle.Release));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(bundle.Release)!, ".staging-*"));
    }

    [Fact]
    public void MissingSignedIndexRemovesStaging()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        File.Delete(bundle.Source + "/" + Index);
        Assert.IsType<UnavailableError>(installer.Install(bundle.Options).Error);
        Assert.False(Directory.Exists(bundle.Release));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(bundle.Release)!, ".staging-*"));
    }

    [Fact]
    public void RefusesPathsDeeperThanUninstallCanRemoveBeforeCreatingDirectories()
    {
        using var bundle = new Bundle();
        var path = "dashboard/" + string.Concat(Enumerable.Repeat("a/", 61)) + "app.js";
        var installer = bundle.Sign([Asset(Index), Asset(path)]);
        Assert.IsType<SecurityViolationError>(installer.Install(bundle.Options).Error);
        Assert.DoesNotContain(bundle.Files.Operations, op =>
            op.StartsWith("EnsureDirectory 755 root:wheel ", StringComparison.Ordinal) &&
            op.EndsWith("/dashboard", StringComparison.Ordinal));
        Assert.False(Directory.Exists(bundle.Release));
        Assert.Empty(Directory.GetDirectories(Path.GetDirectoryName(bundle.Release)!, ".staging-*"));
    }

    [Fact]
    public void ChangingTheAssetListInvalidatesTheDetachedSignature()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        File.WriteAllBytes(bundle.Source + "/" + BundleManifest.FileName, Manifest([Asset(Index)]));
        Assert.IsType<SecurityViolationError>(installer.Install(bundle.Options).Error);
        Assert.False(Directory.Exists(bundle.Release));
    }

    [Fact]
    public void RepairRestoresPermissionsOnlyWhenTheInstalledBytesMatch()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        Success(installer.Install(bundle.Options));
        var path = bundle.Release + "/" + Script;
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.Throws<IOException>(() => bundle.Staging.VerifyInstalled(bundle.Current));
        Success(installer.Repair(new()));
        Assert.Equal((UnixFileMode)420, File.GetUnixFileMode(path));
        Assert.Equal(Content(Script), File.ReadAllBytes(path));
        bundle.Staging.VerifyInstalled(bundle.Current);

        File.WriteAllBytes(path, new byte[Content(Script).Length]);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        Assert.IsType<SecurityViolationError>(installer.Repair(new()).Error);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    [Fact]
    public void InstalledPathsAreCheckedAgainBeforeRepair()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        Success(installer.Install(bundle.Options));
        var release = bundle.Current;
        var invalid = release.Artifact with { DashboardAssets = [Asset(Index), Asset("dashboard/../bin/evil.js")] };
        var error = Assert.Throws<InstallerFailure>(() =>
            bundle.Staging.VerifyInstalled(release with { Artifact = invalid }, repairPermissions: true));
        Assert.IsType<SecurityViolationError>(error.Error);
    }

    [Fact]
    public void AnIdenticalSignedBundleCanBeReappliedAfterRollback()
    {
        using var bundle = new Bundle();
        var installer = bundle.Sign();
        Success(installer.Install(new(Version: "1.0.0")));
        Success(installer.Upgrade(bundle.Options));
        Success(installer.Rollback(new()));
        Success(installer.Upgrade(bundle.Options));
        Assert.Equal(Version, bundle.Current.Version);
        bundle.Staging.VerifyInstalled(bundle.Current);
    }

    [Fact]
    public async Task LockReleasesImmediatelyAcrossConcurrentChildSpawns()
    {
        using var bundle = new Bundle();
        using (bundle.Files.AcquireLock())
        {
            Assert.Throws<IOException>(() => bundle.Files.AcquireLock());
        }

        using var done = new CancellationTokenSource();
        var spawner = Task.Run(() =>
        {
            for (var i = 0; i < 20; i++)
            {
                using var process = Process.Start(new ProcessStartInfo("/usr/bin/true")
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                })!;
                process.WaitForExit();
            }

            done.Cancel();
        });

        var cycles = 0;
        while (!done.IsCancellationRequested || cycles < 10)
        {
            using (bundle.Files.AcquireLock())
            {
                cycles++;
            }
        }

        await spawner;
        Assert.True(cycles >= 10);
    }

    private static void Reject(IReadOnlyList<ReleaseAssetRecord> assets) =>
        Assert.IsType<InvalidValueError>(BundleManifest.ParseAndValidate(Manifest(assets)).Error);

    private static void Success(UnitResult result) =>
        Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);

    private static byte[] Content(string path) => Encoding.UTF8.GetBytes($"Sandbox {path}");
    private static string Hash(string path) => Convert.ToHexStringLower(SHA256.HashData(Content(path)));
    private static ReleaseAssetRecord Asset(string path) => new(path, Content(path).Length, Hash(path));

    private static byte[] Manifest(IReadOnlyList<ReleaseAssetRecord>? assets)
    {
        var engine = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? MihomoReleaseCatalog.Arm64 : MihomoReleaseCatalog.X64;
        var rid = engine.RuntimeIdentifier;
        var artifact = new BundleArtifactRecord(rid,
            Hash("bin/switchboard-installer"), Hash("bin/switchboard-root"), Hash("bin/switchboard-daemon"),
            Hash("bin/switchboard"), engine.Version, engine.ArchiveSha256Hex, Hash("engine/mihomo"),
            Content("engine/mihomo").Length, DashboardAssets: assets);
        var document = new BundleManifestDocument(2, Version, ReleaseChannel.Stable, "1.0.0", Clock.GetUtcNow(), artifact);
        return JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.BundleManifestDocument);
    }

    private sealed class Bundle : IDisposable
    {
        private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("switchboard-dashboard-");
        private readonly InstallerLayout _layout;

        internal Bundle()
        {
            var root = _directory.FullName;
            if (root.StartsWith("/var/", StringComparison.Ordinal) || root.StartsWith("/tmp/", StringComparison.Ordinal))
            {
                root = "/private" + root;
            }

            _layout = new(root);
            Files = new(root);
        }

        internal SandboxSystem Files { get; }
        internal string Source => _layout.RootPrefix + "/source";
        internal string Release => _layout.ReleasesDir + "/" + Version;
        internal InstallerOptions Options => new(SourcePath: Source);
        internal InstalledRelease Current => new InstallerStateStore(Files, _layout).ReadReleaseState()!.Current;
        internal ReleaseStaging Staging => new(Files, _layout, Clock, null);

        internal InstallerOrchestrator Sign(IReadOnlyList<ReleaseAssetRecord>? assets = null)
        {
            string[] paths = ["bin/switchboard-installer", "bin/switchboard-root", "bin/switchboard-daemon",
                "bin/switchboard", "engine/mihomo", Index, Script, Font];
            foreach (var path in paths)
            {
                var file = Source + "/" + path;
                Directory.CreateDirectory(Path.GetDirectoryName(file)!);
                File.WriteAllBytes(file, Content(path));
            }

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var bytes = Manifest(assets ?? Assets);
            File.WriteAllBytes(Source + "/" + BundleManifest.FileName, bytes);
            File.WriteAllBytes(Source + "/" + BundleManifest.SignatureFileName, ReleaseSignatureVerifier.SignManifestForTooling(bytes, "active", key).Value);
            return new(Files, Clock, PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value);
        }

        public void Dispose() => _directory.Delete(recursive: true);
    }
}
