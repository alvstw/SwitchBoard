using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.Operations;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: INV-SIGNED-RELEASES. Exercise tools/release.cs v2 bundle & channel sealing across a process boundary.
public sealed class ReleaseToolProcessE2ETests(ReleaseToolProcessE2ETests.Tool tool) : IClassFixture<ReleaseToolProcessE2ETests.Tool>
{
    private const string DownloadBase = "https://github.com/alvstw/SwitchBoard-releases/releases/download";
    private const string KeyId = "sb-rel-2026-01";
    private const string Index = "dashboard/index.html";
    private const string Script = "dashboard/assets/app.js";
    private readonly string _area = tool.NewArea();
    private string Keys => _area + "/keys";
    private string PrivateKey => Keys + "/private.pem";
    private string PublicKey => Keys + "/public.pem";

    [Fact]
    public async Task GeneratedKeysAreOwnerOnlyAndCannotBeOverwritten()
    {
        await GenerateKeysAsync();
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(PrivateKey));
        using var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(PublicKey));
        Assert.Equal(384, key.KeySize);
        Assert.Equal(key.ExportSubjectPublicKeyInfoPem(), File.ReadAllText(PublicKey));
        var digest = SHA256.HashData(File.ReadAllBytes(PrivateKey));
        await tool.RefuseAsync("private.pem", "generate-dev-keypair", "--out-dir", Keys);
        Assert.Equal(digest, SHA256.HashData(File.ReadAllBytes(PrivateKey)));
        Assert.Equal(key.ExportSubjectPublicKeyInfoPem(), File.ReadAllText(PublicKey));
    }

    [Fact]
    public async Task SealReleaseRequiresMatchingVersionsAndDashboardAcrossBothArchitectures()
    {
        await GenerateKeysAsync();
        var arm = StageBundleDir("arm", "1.0.0", "osx-arm64");
        var intel = StageBundleDir("intel", "1.0.0", "osx-x64");
        var outDir = _area + "/release";
        await tool.RunAsync(SealArgs(arm, intel, DownloadBase, outDir));

        var armZip = outDir + "/switchboard-1.0.0-osx-arm64.zip";
        var x64Zip = outDir + "/switchboard-1.0.0-osx-x64.zip";
        var channelJson = outDir + "/channels/stable.json";
        var channelSig = outDir + "/channels/stable.sig";
        var checksums = outDir + "/SHA256SUMS.txt";

        Assert.True(File.Exists(armZip));
        Assert.True(File.Exists(x64Zip));
        Assert.True(File.Exists(channelJson));
        Assert.True(File.Exists(channelSig));
        Assert.True(File.Exists(checksums));

        await tool.RunAsync("verify-bundle", "--path", armZip, "--public-key-pem", PublicKey);
        await tool.RunAsync("verify-bundle", "--path", x64Zip, "--public-key-pem", PublicKey);
        await tool.RunAsync("verify-channel", "--manifest", channelJson, "--signature", channelSig,
            "--public-key-pem", PublicKey, "--required-download-prefix", DownloadBase + "/");

        // Confirm bundled README.md and documents/*.md plus signed manifest.json/manifest.sig live inside the .zip.
        using (var archive = ZipFile.OpenRead(armZip))
        {
            var names = archive.Entries.Select(e => e.FullName).ToHashSet(StringComparer.Ordinal);
            const string prefix = "switchboard-1.0.0-osx-arm64/";
            Assert.Contains(prefix + BundleManifest.FileName, names);
            Assert.Contains(prefix + BundleManifest.SignatureFileName, names);
            Assert.Contains(prefix + "README.md", names);
            Assert.Contains(prefix + "documents/INSTALL.md", names);
            Assert.Contains(prefix + "documents/LICENSE.md", names);
            Assert.Contains(prefix + "documents/NOTICE.md", names);
            Assert.Contains(prefix + "bin/switchboard-installer", names);
            Assert.Contains(prefix + Index, names);
        }

        var channel = ReadChannel(channelJson);
        Assert.Equal(7, channel.ManifestSequence);
        Assert.Equal(channel.PublishedAtUtc.AddHours(24), channel.ExpiresAtUtc);
        Assert.Equal(2, channel.Artifacts.Count);
        foreach (var artifact in channel.Artifacts)
        {
            var zipPath = Path.Combine(outDir, artifact.ZipFileName);
            Assert.Equal(new FileInfo(zipPath).Length, artifact.ZipSizeBytes);
            Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(zipPath))), artifact.ZipSha256Hex);
            Assert.Equal($"{DownloadBase}/v1.0.0/{artifact.ZipFileName}", artifact.DownloadUrl);
        }

        var sums = File.ReadAllText(checksums);
        Assert.Contains("switchboard-1.0.0-osx-arm64.zip", sums);
        Assert.Contains("switchboard-1.0.0-osx-x64.zip", sums);

        // Version mismatch or dashboard mismatch between arm64 and x64 must be refused.
        await tool.RefuseAsync("Release versions", SealArgs(arm, StageBundleDir("newer", "1.1.0", "osx-x64"), DownloadBase, _area + "/bad-ver"));
        await tool.RefuseAsync("identical dashboard", SealArgs(arm, StageBundleDir("diff", "1.0.0", "osx-x64", "other"), DownloadBase, _area + "/bad-dash"));
        await tool.RefuseAsync("https://github.com/OWNER/REPO/releases/download", SealArgs(arm, intel, "https://example.test/releases/download", _area + "/bad-url"));
        await tool.RefuseAsync("pinned release origin", "verify-channel", "--manifest", channelJson, "--signature", channelSig,
            "--public-key-pem", PublicKey, "--required-download-prefix", "https://github.com/other/repo/releases/download/");
    }

    [Fact]
    public async Task DetachedSignatureRejectsTamperingAndCompiledTrustRejectsDevKeys()
    {
        await GenerateKeysAsync();
        var rid = CurrentRid();
        var dir = StageBundleDir("single", "1.0.0", rid);
        var zipPath = _area + "/single.zip";
        await tool.RunAsync("sign-bundle", "--bundle-dir", dir, "--private-key-pem", PrivateKey, "--key-id", KeyId, "--out-zip", zipPath, "--sequence", "5");
        await tool.RunAsync("verify-bundle", "--path", zipPath, "--public-key-pem", PublicKey);

        var unpacked = _area + "/single-unpacked";
        ZipFile.ExtractToDirectory(zipPath, unpacked);
        var bundleRoot = Path.Combine(unpacked, $"switchboard-1.0.0-{rid}");
        await tool.RunAsync("verify-bundle", "--path", bundleRoot, "--public-key-pem", PublicKey);

        // Compiled production trust must refuse a dev-key signature even with the production key ID.
        await tool.RefuseAsync("signature does not match", "verify-bundle", "--path", zipPath, "--compiled-trust");

        // Flipping one byte in otherwise valid manifest JSON invalidates the signature.
        var manifestPath = Path.Combine(bundleRoot, BundleManifest.FileName);
        var bytes = File.ReadAllBytes(manifestPath);
        var offset = bytes.AsSpan().IndexOf("fixture"u8);
        Assert.True(offset >= 0);
        bytes[offset] = (byte)'F';
        File.WriteAllBytes(manifestPath, bytes);
        Assert.Equal("Fixture", BundleManifest.ParseAndValidate(bytes).Value.ReleaseNotesSummary);
        await tool.RefuseAsync("signature does not match", "verify-bundle", "--path", bundleRoot, "--public-key-pem", PublicKey);
    }

    [Fact]
    public async Task InstallerSelectsSealedZipArchivesDirectlyAcrossUpgradeAndRollback()
    {
        await GenerateKeysAsync();
        var rid = CurrentRid();
        var v1Dir = StageBundleDir("v1", "1.0.0", rid);
        var v2Dir = StageBundleDir("v2", "1.1.0", rid);
        var v1Zip = _area + "/switchboard-1.0.0-" + rid + ".zip";
        var v2Zip = _area + "/switchboard-1.1.0-" + rid + ".zip";
        await tool.RunAsync("sign-bundle", "--bundle-dir", v1Dir, "--private-key-pem", PrivateKey, "--key-id", KeyId, "--out-zip", v1Zip, "--sequence", "10");
        await tool.RunAsync("sign-bundle", "--bundle-dir", v2Dir, "--private-key-pem", PrivateKey, "--key-id", KeyId, "--out-zip", v2Zip, "--sequence", "11");

        var sandbox = _area + "/sandbox";
        var files = new SandboxSystem(sandbox);
        var layout = new InstallerLayout(sandbox);
        var store = new InstallerStateStore(files, layout);
        var ring = PinnedReleaseTrust.CreatePinnedTrustRing(KeyId, File.ReadAllText(PublicKey)).Value;
        var installer = new InstallerOrchestrator(files, TimeProvider.System, ring);

        Success(installer.Install(new(SourcePath: v1Zip, TrustSystemCa: false)));
        var pem = File.ReadAllText(layout.PublicCaPemPath);
        using var ca = X509Certificate2.CreateFromPem(pem);
        Assert.Equal(ca.ExportCertificatePem(), pem);
        Assert.Equal(File.ReadAllText(layout.CaPemPath), pem);
        CheckSelected(v1Dir, 10);

        Success(installer.Upgrade(new(SourcePath: v2Zip)));
        CheckSelected(v2Dir, 11);

        Success(installer.Rollback(new()));
        CheckSelected(v1Dir, 11);

        Success(installer.Uninstall(new()));
        Assert.False(Directory.Exists(layout.BaseDir));
        Assert.Null(files.ReadLink(layout.BinSymlinkPath));
        Assert.Null(files.ReadLink(layout.InstallerSymlinkPath));
        Assert.False(File.Exists(layout.RootPlistPath));
        Assert.False(File.Exists(layout.DaemonPlistPath));
        Assert.DoesNotContain(files.Operations, operation => operation.Contains("ScopedSystemTrust", StringComparison.Ordinal));

        void CheckSelected(string expectedDir, long expectedMaxSeq)
        {
            var expected = BundleManifest.ParseAndValidate(File.ReadAllBytes(Path.Combine(expectedDir, BundleManifest.FileName))).Value;
            var state = store.ReadReleaseState()!;
            var current = state.Current;
            Assert.Equal(expected.Version.ToString(), current.Version);
            Assert.Equal(expected.Artifact, current.Artifact);
            Assert.Equal(expectedMaxSeq, state.LastManifestSequence);
            Assert.Equal(layout.ReleaseDir(expected.Version), files.ReadLink(layout.CurrentLinkPath));
            foreach (var asset in current.Artifact.DashboardAssets!)
            {
                var bytes = File.ReadAllBytes(layout.CurrentLinkPath + "/" + asset.RelativePath);
                Assert.Equal(asset.SizeBytes, bytes.LongLength);
                Assert.Equal(asset.Sha256Hex, Convert.ToHexStringLower(SHA256.HashData(bytes)));
            }

            Assert.Equal(pem, File.ReadAllText(layout.PublicCaPemPath));
            Assert.False(store.ReadCaTrustRecord()!.InstalledToSystemTrust);
        }

        static void Success(UnitResult result) => Assert.True(result.IsSuccess, result.IsFailure ? result.Error.Message : null);
    }

    private Task GenerateKeysAsync() => tool.RunAsync("generate-dev-keypair", "--out-dir", Keys);

    private string[] SealArgs(string armDir, string x64Dir, string downloadUrlBase, string outDir) =>
        ["seal-release", "--arm64-dir", armDir, "--x64-dir", x64Dir, "--download-url-base", downloadUrlBase,
            "--sequence", "7", "--ttl-hours", "24", "--private-key-pem", PrivateKey, "--key-id", KeyId, "--out-dir", outDir];

    private static string CurrentRid() => RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64";

    private static ChannelManifest ReadChannel(string path) => ChannelManifest.ParseAndValidate(File.ReadAllBytes(path)).Value;

    private string StageBundleDir(string name, string version, string rid, string dashboard = "app")
    {
        var directory = _area + "/" + name;
        var engine = MihomoReleaseCatalog.All.Single(item => item.RuntimeIdentifier == rid);
        var binary = Write("engine/mihomo");
        Write("README.md", "# SwitchBoard\n");
        Write("documents/INSTALL.md", "# Install\n");
        Write("documents/LICENSE.md", "Apache License, Version 2.0\n");
        Write("documents/NOTICE.md", "SwitchBoard\nCopyright 2026 alvstw\n");
        var artifact = new BundleArtifactRecord(rid,
            Write("bin/switchboard-installer").Sha256Hex, Write("bin/switchboard-root").Sha256Hex,
            Write("bin/switchboard-daemon").Sha256Hex, Write("bin/switchboard").Sha256Hex,
            engine.Version, engine.ArchiveSha256Hex, binary.Sha256Hex, binary.SizeBytes,
            DashboardAssets: [Write(Index, "<script src='/assets/app.js'></script>"), Write(Script, $"export default '{dashboard}-{version}'")]);
        var document = new BundleManifestDocument(2, version, ReleaseChannel.Stable, "1.0.0",
            DateTimeOffset.UtcNow, artifact, "fixture");
        File.WriteAllBytes(Path.Combine(directory, BundleManifest.FileName),
            JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.BundleManifestDocument));
        return directory;

        ReleaseAssetRecord Write(string relative, string? content = null)
        {
            byte[] bytes;
            if (content is null && (relative.StartsWith("bin/", StringComparison.Ordinal) || relative == "engine/mihomo"))
            {
                bytes = new byte[64];
                global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0, 4), 0xFEEDFACFu);
                global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(4, 4),
                    rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u);
                global::System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(12, 4), 2u);
                var label = Encoding.UTF8.GetBytes($"{relative} {version} {rid}");
                label.AsSpan(0, Math.Min(label.Length, 32)).CopyTo(bytes.AsSpan(32));
            }
            else
            {
                bytes = Encoding.UTF8.GetBytes(content ?? $"{relative} {version} {rid}");
            }

            var file = directory + "/" + relative;
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllBytes(file, bytes);
            return new(relative, bytes.Length, Convert.ToHexStringLower(SHA256.HashData(bytes)));
        }
    }

    // One offline build per class. Copy only the tool and its package-free source projects, never checkout metadata.
    public sealed class Tool : IDisposable
    {
        private readonly string _root = "/private/tmp/sb-e2e-" + Guid.NewGuid().ToString("N")[..8];
        private bool _built;

        public Tool()
        {
            var repo = new DirectoryInfo(AppContext.BaseDirectory);
            while (!File.Exists(Path.Combine(repo.FullName, "SwitchBoard.slnx")))
                repo = repo.Parent ?? throw new DirectoryNotFoundException("Cannot find SwitchBoard.slnx.");
            Directory.CreateDirectory(_root, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            try
            {
                foreach (var file in new[] { "global.json", "Directory.Build.props", "Directory.Build.targets",
                    "Directory.Packages.props", "tools/release.cs" })
                    Copy(file);
                foreach (var project in new[] { "foundation/SwitchBoard.Kernel", "foundation/SwitchBoard.Release",
                    "platform/SwitchBoard.Platform.Contracts", "modules/Network/SwitchBoard.Network.Contracts",
                    "modules/Network/SwitchBoard.Network.Domain", "modules/Network/SwitchBoard.Network.Internal",
                    "modules/Network/SwitchBoard.Network.Mihomo" })
                    CopySource(new DirectoryInfo(Path.Combine(repo.FullName, "src", project)));
                File.WriteAllText(_root + "/NuGet.Config",
                    "<configuration><packageSources><clear /></packageSources></configuration>");
            }
            catch
            {
                Dispose();
                throw;
            }

            void CopySource(DirectoryInfo directory)
            {
                foreach (var entry in directory.EnumerateFileSystemInfos())
                {
                    if (entry.Name is "bin" or "obj" or ".git" || entry.LinkTarget is not null) continue;
                    if (entry is DirectoryInfo child) CopySource(child);
                    else if (entry.Extension is ".cs" or ".csproj") Copy(Path.GetRelativePath(repo.FullName, entry.FullName));
                }
            }

            void Copy(string file)
            {
                var destination = Path.Combine(_root, file);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(Path.Combine(repo.FullName, file), destination);
            }
        }

        internal string NewArea() => Directory.CreateDirectory(_root + "/" + Guid.NewGuid().ToString("N")).FullName;

        internal Task RunAsync(params string[] args) => ExecuteAsync(null, args);
        internal Task RefuseAsync(string reason, params string[] args) => ExecuteAsync(reason, args);

        private async Task ExecuteAsync(string? refusal, string[] args)
        {
            var start = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = _root,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            start.Environment.Clear();
            start.Environment["PATH"] = Environment.GetEnvironmentVariable("PATH");
            start.Environment["HOME"] = _root;
            start.Environment["DOTNET_CLI_HOME"] = _root;
            start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
            start.Environment["DOTNET_GENERATE_ASPNET_CERTIFICATE"] = "false";
            start.Environment["DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE"] = "1";
            start.Environment["NUGET_HTTP_CACHE_PATH"] = _root + "/http";
            start.Environment["TMPDIR"] = _root;
            start.Environment["MSBUILDDISABLENODEREUSE"] = "1";
            start.Environment["UseSharedCompilation"] = "false";
            start.ArgumentList.Add("run");
            // No native publication here. The SDK's file-app default otherwise restores AOT packs.
            start.ArgumentList.Add("-p:PublishAot=false");
            if (_built) start.ArgumentList.Add("--no-build");
            foreach (var argument in new[] { "--file", "tools/release.cs", "--" }.Concat(args))
                start.ArgumentList.Add(argument);
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start dotnet.");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            try
            {
                await Task.WhenAll(process.WaitForExitAsync(), stdout, stderr).WaitAsync(TimeSpan.FromSeconds(60));
            }
            catch (TimeoutException)
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                throw;
            }
            Assert.True(process.ExitCode == (refusal is null ? 0 : 1), $"{args[0]} exited {process.ExitCode}: {await stderr}\n{await stdout}");
            if (refusal is not null) Assert.Contains(refusal, await stderr);
            _built = true;
        }

        public void Dispose() => Directory.Delete(_root, recursive: true);
    }
}
