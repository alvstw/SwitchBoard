using System.Diagnostics;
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

// SECURITY INVARIANT: INV-SIGNED-RELEASES. Exercise the command parser and detached files across a process boundary.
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
    public async Task MergeRequiresTheSameReleaseAndDashboardOnBothArchitectures()
    {
        var arm = Bundle("arm", "1.0.0", "osx-arm64");
        var intel = Bundle("intel", "1.0.0", "osx-x64");
        var output = _area + "/release-manifest.json";
        await tool.RunAsync(Merge(intel, output));
        var merged = Read(output);
        Assert.Equal("1.0.0", merged.Version.ToString());
        Assert.Equal([Assert.Single(Read(arm).Artifacts), Assert.Single(Read(intel).Artifacts)], merged.Artifacts);

        var refused = _area + "/refused.json";
        await tool.RefuseAsync("Release versions", Merge(Bundle("newer", "1.1.0", "osx-x64"), refused));
        Assert.False(File.Exists(refused));
        await tool.RefuseAsync("identical dashboard", Merge(Bundle("different", "1.0.0", "osx-x64", "other"), refused));
        Assert.False(File.Exists(refused));

        string[] Merge(string x64, string destination) =>
            ["merge-manifests", "--arm64-manifest", arm, "--x64-manifest", x64, "--out-manifest", destination];
    }

    [Fact]
    public async Task DetachedSignatureRejectsOneChangedByteInOtherwiseValidJson()
    {
        await GenerateKeysAsync();
        var path = await SignAsync("1.0.0");
        await tool.RunAsync(Verify(path));
        var bytes = File.ReadAllBytes(path);
        var offset = bytes.AsSpan().IndexOf("fixture"u8);
        Assert.True(offset >= 0);
        bytes[offset] = (byte)'F';
        File.WriteAllBytes(path, bytes);
        Assert.Equal("Fixture", Read(path).Document.ReleaseNotesSummary);
        await tool.RefuseAsync("signature does not match", Verify(path));
    }

    [Fact]
    public async Task CompiledTrustRejectsADevKeyEvenWithTheProductionKeyId()
    {
        await GenerateKeysAsync();
        var path = await SignAsync("1.0.0");
        await tool.RunAsync(Verify(path));
        await tool.RefuseAsync("signature does not match", "verify-manifest", "--manifest", path,
            "--signature", Path.ChangeExtension(path, ".sig"), "--compiled-trust");
    }

    [Fact]
    public async Task StableChannelBindsTheSignedDownloadToItsGitHubRepository()
    {
        await GenerateKeysAsync();
        var path = await SignAsync("1.0.0");
        await tool.RunAsync(Channel(DownloadBase, _area));
        var channel = _area + "/channels/stable.json";
        await tool.RunAsync([.. Verify(channel), "--required-download-prefix", DownloadBase + "/"]);
        var manifest = Read(channel);
        Assert.Equal(7, manifest.ManifestSequence);
        Assert.Equal(manifest.PublishedAtUtc.AddHours(24), manifest.ExpiresAtUtc);
        var artifact = Assert.Single(manifest.Artifacts);
        Assert.Equal($"{DownloadBase}/v1.0.0/{artifact.ZipFileName}", artifact.DownloadUrl);
        await tool.RefuseAsync("pinned release origin", [.. Verify(channel), "--required-download-prefix",
            "https://github.com/other/repo/releases/download/"]);
        await tool.RefuseAsync("HTTPS GitHub release download URL",
            Channel("https://example.test/other/repo/releases/download", _area + "/invalid"));
        Assert.False(Directory.Exists(_area + "/invalid/channels"));

        string[] Channel(string url, string destination) =>
            ["generate-channel", "--manifest", path, "--download-url-base", url, "--sequence", "7", "--ttl-hours", "24",
                "--private-key-pem", PrivateKey, "--key-id", KeyId, "--out-dir", destination];
    }

    [Fact]
    public async Task InstallerSelectsSignedBundlesAndPreservesTheHeadlessCaAcrossUpgradeAndRollback()
    {
        await GenerateKeysAsync();
        var first = await SignAsync("1.0.0");
        var next = await SignAsync("1.1.0");
        var files = new SandboxSystem(_area);
        var layout = new InstallerLayout(_area);
        var store = new InstallerStateStore(files, layout);
        var ring = PinnedReleaseTrust.CreatePinnedTrustRing(KeyId, File.ReadAllText(PublicKey)).Value;
        var installer = new InstallerOrchestrator(files, TimeProvider.System, ring);

        Success(installer.Install(new(SourceDirectory: Path.GetDirectoryName(first), TrustSystemCa: false)));
        var pem = File.ReadAllText(layout.PublicCaPemPath);
        using var ca = X509Certificate2.CreateFromPem(pem);
        Assert.Equal(ca.ExportCertificatePem(), pem);
        Assert.Equal(File.ReadAllText(layout.CaPemPath), pem);
        CheckSelected(first);
        Success(installer.Upgrade(new(SourceDirectory: Path.GetDirectoryName(next))));
        CheckSelected(next);
        Success(installer.Rollback(new()));
        CheckSelected(first);
        Success(installer.Uninstall(new()));
        Assert.False(Directory.Exists(layout.BaseDir));
        Assert.Null(files.ReadLink(layout.BinSymlinkPath));
        Assert.Null(files.ReadLink(layout.InstallerSymlinkPath));
        Assert.False(File.Exists(layout.RootPlistPath));
        Assert.False(File.Exists(layout.DaemonPlistPath));
        Assert.DoesNotContain(files.Operations, operation => operation.Contains("ScopedSystemTrust", StringComparison.Ordinal));

        void CheckSelected(string manifest)
        {
            var expected = Read(manifest);
            var current = store.ReadReleaseState()!.Current;
            Assert.Equal(expected.Version.ToString(), current.Version);
            Assert.Equal(Assert.Single(expected.Artifacts), current.Artifact);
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

    private async Task<string> SignAsync(string version)
    {
        var rid = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "osx-arm64" : "osx-x64";
        var path = Bundle(version, version, rid);
        await tool.RunAsync("sign-manifest", "--manifest", path, "--private-key-pem", PrivateKey,
            "--key-id", KeyId, "--out-sig", Path.ChangeExtension(path, ".sig"));
        return path;
    }

    private string[] Verify(string path) =>
        ["verify-manifest", "--manifest", path, "--signature", Path.ChangeExtension(path, ".sig"),
            "--public-key-pem", PublicKey];

    private static ReleaseManifest Read(string path) => ReleaseManifest.ParseAndValidate(File.ReadAllBytes(path)).Value;

    private string Bundle(string name, string version, string rid, string dashboard = "app")
    {
        var directory = _area + "/" + name;
        var engine = MihomoReleaseCatalog.All.Single(item => item.RuntimeIdentifier == rid);
        var binary = Write("engine/mihomo");
        var artifact = new ReleaseArtifactRecord(rid, $"switchboard-{version}-{rid}.zip", 1, new string('a', 64),
            Write("bin/switchboard-installer").Sha256Hex, Write("bin/switchboard-root").Sha256Hex,
            Write("bin/switchboard-daemon").Sha256Hex, Write("bin/switchboard").Sha256Hex,
            engine.Version, engine.ArchiveSha256Hex, binary.Sha256Hex, binary.SizeBytes,
            DashboardAssets: [Write(Index, "<script src='/assets/app.js'></script>"), Write(Script, $"export default '{dashboard}-{version}'")]);
        var document = new ReleaseManifestDocument(1, version, ReleaseChannel.Stable, "1.0.0",
            DateTimeOffset.UtcNow, [artifact], "fixture");
        var path = directory + "/release-manifest.json";
        File.WriteAllBytes(path, JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ReleaseManifestDocument));
        return path;

        ReleaseAssetRecord Write(string relative, string? content = null)
        {
            var bytes = Encoding.UTF8.GetBytes(content ?? $"{relative} {version} {rid}");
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
