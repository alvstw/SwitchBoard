using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: INV-SIGNED-RELEASES & INV-ENGINE-PINNED.
// Enforce GitHub CI/CD workflow pins, environment isolation, SLSA provenance, and install.sh P-384 verification.
public sealed partial class WorkflowAndInstallScriptSecurityTests
{
    private const string Origin = "https://github.com/alvstw/SwitchBoard-releases/releases/download/";

    [GeneratedRegex(@"^\s*-?\s*uses:\s*([^\s#]+)", RegexOptions.Multiline)]
    private static partial Regex UsesDirectiveRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")]
    private static partial Regex PinnedActionRegex();

    private static string FindRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory.FullName, "SwitchBoard.slnx")))
        {
            directory = directory.Parent ?? throw new DirectoryNotFoundException("Cannot locate SwitchBoard.slnx.");
        }

        return directory.FullName;
    }

    private static string ExportCompiledActivePublicKeyPem()
    {
        var ring = PinnedReleaseTrust.CreateCompiledTrustRing();
        Assert.True(ring.IsSuccess);
        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(ring.Value.ActiveKey.SubjectPublicKeyInfoDer, out _);
        return key.ExportSubjectPublicKeyInfoPem().Replace("\r\n", "\n", StringComparison.Ordinal).Trim();
    }

    [Fact]
    public void WorkflowsInventoryAndPinEveryExternalActionByCommitSha()
    {
        var root = FindRepositoryRoot();
        var githubDir = Path.Combine(root, ".github");
        var files = Directory.EnumerateFiles(githubDir, "*", SearchOption.AllDirectories)
            .Select(path => Path.GetRelativePath(githubDir, path).Replace('\\', '/'))
            .OrderBy(static path => path, StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(
            [
                "workflows/ci.yml",
                "workflows/publish-docs.yml",
                "workflows/release.yml",
            ],
            files);

        foreach (var relative in files)
        {
            var text = File.ReadAllText(Path.Combine(githubDir, relative));
            Assert.Contains("permissions:\n  contents: read\n", text, StringComparison.Ordinal);

            var matches = UsesDirectiveRegex().Matches(text);
            Assert.NotEmpty(matches);
            foreach (Match match in matches)
            {
                var target = match.Groups[1].Value;
                if (target == "./.github/workflows/ci.yml")
                {
                    continue;
                }

                Assert.True(
                    PinnedActionRegex().IsMatch(target),
                    $"{relative} must pin action '{target}' to a 40-character commit SHA.");

                if (target.StartsWith("actions/checkout@", StringComparison.Ordinal))
                {
                    var after = text[match.Index..Math.Min(text.Length, match.Index + 200)];
                    Assert.Contains("persist-credentials: false", after, StringComparison.Ordinal);
                }
            }
        }
    }

    [Fact]
    public void ReleaseAndDocsWorkflowsEnforceEnvironmentIsolationProvenanceAndEnginePins()
    {
        var root = FindRepositoryRoot();
        var ci = File.ReadAllText(Path.Combine(root, ".github/workflows/ci.yml"));
        var release = File.ReadAllText(Path.Combine(root, ".github/workflows/release.yml"));
        var publishDocs = File.ReadAllText(Path.Combine(root, ".github/workflows/publish-docs.yml"));

        Assert.Contains("npm audit --omit=dev --audit-level=low", ci, StringComparison.Ordinal);

        Assert.Contains("environment: docs-publish", publishDocs, StringComparison.Ordinal);
        Assert.DoesNotContain("release-signing", publishDocs, StringComparison.Ordinal);
        Assert.DoesNotContain("SWITCHBOARD_RELEASE_SIGNING_KEY_PEM", publishDocs, StringComparison.Ordinal);

        var publishIndex = release.IndexOf("\n  publish:\n", StringComparison.Ordinal);
        Assert.True(publishIndex > 0);
        var buildSection = release[..publishIndex];
        var publishSection = release[publishIndex..];

        Assert.Contains("cache: false", buildSection, StringComparison.Ordinal);
        Assert.Contains("package-manager-cache: false", buildSection, StringComparison.Ordinal);
        Assert.Contains("dotnet restore SwitchBoard.slnx --locked-mode --no-http-cache", buildSection, StringComparison.Ordinal);
        Assert.Contains(MihomoReleaseCatalog.Arm64ArchiveSha256Hex, buildSection, StringComparison.Ordinal);
        Assert.Contains(MihomoReleaseCatalog.X64ArchiveSha256Hex, buildSection, StringComparison.Ordinal);
        Assert.Contains($"mihomo-darwin-$ENGINE_ARCH-{MihomoReleaseCatalog.PinnedVersion}.gz", buildSection, StringComparison.Ordinal);
        Assert.Contains(
            $"https://github.com/MetaCubeX/mihomo/releases/download/{MihomoReleaseCatalog.PinnedVersion}/$archive",
            buildSection,
            StringComparison.Ordinal);

        var matrixMatches = Regex.Matches(
            buildSection,
            @"-\s+rid:\s*(osx-(?:arm64|x64))\s+engine_arch:\s*(arm64|amd64)\s+engine_sha256:\s*([0-9a-f]{64})\s+engine_bin_sha256:\s*([0-9a-f]{64})");
        Assert.Equal(2, matrixMatches.Count);
        var releaseMatrix = matrixMatches.ToDictionary(
            static m => m.Groups[1].Value,
            static m => (Arch: m.Groups[2].Value, ArchiveSha: m.Groups[3].Value, BinarySha: m.Groups[4].Value),
            StringComparer.Ordinal);
        Assert.Equal("arm64", releaseMatrix["osx-arm64"].Arch);
        Assert.Equal(MihomoReleaseCatalog.Arm64ArchiveSha256Hex, releaseMatrix["osx-arm64"].ArchiveSha);
        Assert.Equal("amd64", releaseMatrix["osx-x64"].Arch);
        Assert.Equal(MihomoReleaseCatalog.X64ArchiveSha256Hex, releaseMatrix["osx-x64"].ArchiveSha);

        var releaseTool = File.ReadAllText(Path.Combine(root, "tools/release.cs"));
        Assert.Contains($"engine.Version != \"{MihomoReleaseCatalog.PinnedVersion}\"", releaseTool, StringComparison.Ordinal);
        var toolPinsMatch = Regex.Match(
            releaseTool,
            @"rid\s*==\s*""osx-arm64""\s*\?\s*\(([0-9_]+)L,\s*""([0-9a-f]{64})""\)\s*:\s*\(([0-9_]+)L,\s*""([0-9a-f]{64})""\)");
        Assert.True(toolPinsMatch.Success, "tools/release.cs must declare per-RID (size, sha256) engine executable pins.");
        var armBinSize = long.Parse(toolPinsMatch.Groups[1].Value.Replace("_", "", StringComparison.Ordinal), CultureInfo.InvariantCulture);
        var armBinSha = toolPinsMatch.Groups[2].Value;
        var x64BinSize = long.Parse(toolPinsMatch.Groups[3].Value.Replace("_", "", StringComparison.Ordinal), CultureInfo.InvariantCulture);
        var x64BinSha = toolPinsMatch.Groups[4].Value;
        Assert.Equal(releaseMatrix["osx-arm64"].BinarySha, armBinSha);
        Assert.Equal(releaseMatrix["osx-x64"].BinarySha, x64BinSha);

        var thirdPartyLicenses = File.ReadAllText(Path.Combine(root, "release/documents/THIRD-PARTY-LICENSES.md"));
        Assert.Contains($"## mihomo {MihomoReleaseCatalog.PinnedVersion}", thirdPartyLicenses, StringComparison.Ordinal);
        Assert.Contains(
            $"| Apple silicon (`osx-arm64`) | [{MihomoReleaseCatalog.Arm64.ArchiveFileName}]({MihomoReleaseCatalog.Arm64.DownloadUrl}) | {MihomoReleaseCatalog.Arm64.ArchiveSizeBytes.ToString("N0", CultureInfo.InvariantCulture)} | `{MihomoReleaseCatalog.Arm64ArchiveSha256Hex}` |",
            thirdPartyLicenses,
            StringComparison.Ordinal);
        Assert.Contains(
            $"| Apple silicon (`osx-arm64`) | `engine/mihomo` | {armBinSize.ToString("N0", CultureInfo.InvariantCulture)} | `{armBinSha}` |",
            thirdPartyLicenses,
            StringComparison.Ordinal);
        Assert.Contains(
            $"| Intel (`osx-x64`) | [{MihomoReleaseCatalog.X64.ArchiveFileName}]({MihomoReleaseCatalog.X64.DownloadUrl}) | {MihomoReleaseCatalog.X64.ArchiveSizeBytes.ToString("N0", CultureInfo.InvariantCulture)} | `{MihomoReleaseCatalog.X64ArchiveSha256Hex}` |",
            thirdPartyLicenses,
            StringComparison.Ordinal);
        Assert.Contains(
            $"| Intel (`osx-x64`) | `engine/mihomo` | {x64BinSize.ToString("N0", CultureInfo.InvariantCulture)} | `{x64BinSha}` |",
            thirdPartyLicenses,
            StringComparison.Ordinal);
        Assert.DoesNotContain("id-token: write", buildSection, StringComparison.Ordinal);
        Assert.DoesNotContain("attestations: write", buildSection, StringComparison.Ordinal);
        Assert.DoesNotContain("SWITCHBOARD_RELEASE_SIGNING_KEY_PEM", buildSection, StringComparison.Ordinal);
        Assert.DoesNotContain("COMPANION_RELEASES_TOKEN", buildSection, StringComparison.Ordinal);

        Assert.Contains("environment: release-signing", publishSection, StringComparison.Ordinal);
        Assert.Contains("id-token: write", publishSection, StringComparison.Ordinal);
        Assert.Contains("attestations: write", publishSection, StringComparison.Ordinal);
        Assert.Contains("actions/attest-build-provenance@", publishSection, StringComparison.Ordinal);
        Assert.Contains("${{ env.OUT }}/switchboard-${{ env.VERSION }}-osx-arm64.zip", publishSection, StringComparison.Ordinal);
        Assert.Contains("${{ env.OUT }}/switchboard-${{ env.VERSION }}-osx-x64.zip", publishSection, StringComparison.Ordinal);
        Assert.Contains("${{ env.OUT }}/SHA256SUMS.txt", publishSection, StringComparison.Ordinal);
        Assert.Contains("${{ env.OUT }}/channels/${{ env.CHANNEL }}.json", publishSection, StringComparison.Ordinal);
        Assert.Contains("${{ env.OUT }}/channels/${{ env.CHANNEL }}.sig", publishSection, StringComparison.Ordinal);
        Assert.Contains("release/install.sh", publishSection, StringComparison.Ordinal);
        Assert.Single(Regex.Matches(release, "SWITCHBOARD_RELEASE_SIGNING_KEY_PEM"));
        Assert.Single(Regex.Matches(release, "COMPANION_RELEASES_TOKEN"));
    }

    [Fact]
    public async Task InstallScriptAndPublicDocsPinCompiledTrustKeyAndOrigins()
    {
        var root = FindRepositoryRoot();
        var scriptPath = Path.Combine(root, "release/install.sh");
        var script = File.ReadAllText(scriptPath).Replace("\r\n", "\n", StringComparison.Ordinal);
        var readme = File.ReadAllText(Path.Combine(root, "release/documents/README.md")).Replace("\r\n", "\n", StringComparison.Ordinal);

        var (exitCode, _, stderr) = await RunShellAsync("/bin/sh", "-n", scriptPath);
        Assert.True(exitCode == 0, $"sh -n release/install.sh failed: {stderr}");

        var ring = PinnedReleaseTrust.CreateCompiledTrustRing().Value;
        var expectedPem = ExportCompiledActivePublicKeyPem();

        Assert.Contains($"FEED_BASE=\"{PinnedReleaseTrust.DefaultFeedBaseUrl}\"", script, StringComparison.Ordinal);
        Assert.Contains($"DOWNLOAD_PREFIX=\"{PinnedReleaseTrust.DefaultDownloadUrlPrefix}\"", script, StringComparison.Ordinal);
        Assert.Contains($"PINNED_KEY_ID=\"{ring.ActiveKey.KeyId}\"", script, StringComparison.Ordinal);
        Assert.Contains(expectedPem, script, StringComparison.Ordinal);

        Assert.Contains(ring.ActiveKey.KeyId, readme, StringComparison.Ordinal);
        Assert.Contains(expectedPem, readme, StringComparison.Ordinal);
        Assert.Contains("gh attestation verify switchboard-<VERSION>-osx-arm64.zip --repo alvstw/SwitchBoard", readme, StringComparison.Ordinal);
        Assert.DoesNotContain("AGENTS.md", readme, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PRIVATE KEY", readme, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InstallScriptVerifierAuthenticatesP384SignaturesAndRefusesTamperingOrExpiry()
    {
        var root = FindRepositoryRoot();
        var script = File.ReadAllText(Path.Combine(root, "release/install.sh")).Replace("\r\n", "\n", StringComparison.Ordinal);
        const string beginMarker = "# --- begin channel-verification ---";
        const string endMarker = "# --- end channel-verification ---";
        var start = script.IndexOf(beginMarker, StringComparison.Ordinal);
        var end = script.IndexOf(endMarker, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start);
        var verifierSnippet = script[start..(end + endMarker.Length)];

        var tempDir = Directory.CreateTempSubdirectory("sb-install-verify-").FullName;
        try
        {
            var harnessPath = Path.Combine(tempDir, "harness.sh");
            var harness = $$"""
                #!/bin/sh
                set -eu
                fail() {
                  printf '%s\n' "$1" >&2
                  exit 1
                }
                {{verifierSnippet}}
                mode="$1"
                shift
                if [ "$mode" = "sig" ]; then
                  verify_channel_signature "$1" "$2" "$3" "$4" "$5"
                elif [ "$mode" = "fresh" ]; then
                  verify_channel_freshness "$1" "$2"
                else
                  fail "Unknown mode"
                fi
                """;
            File.WriteAllText(harnessPath, harness.Replace("\r\n", "\n", StringComparison.Ordinal));

            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            using var otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var keyPemPath = Path.Combine(tempDir, "key.pem");
            var otherKeyPemPath = Path.Combine(tempDir, "other.pem");
            File.WriteAllText(keyPemPath, key.ExportSubjectPublicKeyInfoPem());
            File.WriteAllText(otherKeyPemPath, otherKey.ExportSubjectPublicKeyInfoPem());

            var publishedAt = new DateTimeOffset(2026, 12, 16, 4, 0, 0, TimeSpan.Zero);
            var expiresAt = new DateTimeOffset(2026, 12, 23, 4, 0, 0, TimeSpan.Zero);
            var pin = new string('a', 64);
            var zipName = "switchboard-1.0.0-osx-arm64.zip";
            var doc = new ChannelManifestDocument(
                2,
                "1.0.0",
                ReleaseChannel.Stable,
                "1.0.0",
                publishedAt,
                1,
                expiresAt,
                [
                    new ChannelArtifactRecord(
                        zipName,
                        1024,
                        pin,
                        $"{Origin}v1.0.0/{zipName}",
                        new BundleArtifactRecord("osx-arm64", pin, pin, pin, pin, "v1.19.36", pin, pin, 512)),
                ],
                "SwitchBoard 1.0.0");
            var manifestBytes = JsonSerializer.SerializeToUtf8Bytes(doc, ReleaseJsonContext.Default.ChannelManifestDocument);
            var manifestPath = Path.Combine(tempDir, "channel.json");
            File.WriteAllBytes(manifestPath, manifestBytes);

            // Exercise all four DER sign-bit combinations on r[0] and s[0] (< 0x80 vs >= 0x80).
            var seenMask = 0;
            byte[]? lastValidSig = null;
            for (var attempt = 0; attempt < 64 && seenMask != 0b1111; attempt++)
            {
                var sigBytes = ReleaseSignatureVerifier.SignManifestForTooling(manifestBytes, "sb-rel-2026-01", key).Value;
                var sigDoc = JsonSerializer.Deserialize(sigBytes, ReleaseJsonContext.Default.ReleaseSignatureDocument)!;
                var raw = Convert.FromBase64String(sigDoc.SignatureBase64);
                var bit = ((raw[0] >= 0x80 ? 1 : 0) << 1) | (raw[48] >= 0x80 ? 1 : 0);
                var flag = 1 << bit;
                if ((seenMask & flag) != 0)
                {
                    continue;
                }

                seenMask |= flag;
                lastValidSig = sigBytes;
                var sigPath = Path.Combine(tempDir, $"sig-{attempt}.json");
                File.WriteAllBytes(sigPath, sigBytes);
                var (code, _, err) = await RunShellAsync("/bin/sh", harnessPath, "sig", manifestPath, sigPath, "sb-rel-2026-01", keyPemPath, tempDir);
                Assert.True(code == 0, $"Expected valid P-384 signature (mask {bit}) to pass, got: {err}");
            }

            Assert.Equal(0b1111, seenMask);
            var validSigPath = Path.Combine(tempDir, "valid.sig");
            File.WriteAllBytes(validSigPath, lastValidSig!);

            // Tampered manifest must fail verification.
            var tamperedPath = Path.Combine(tempDir, "tampered.json");
            var tampered = (byte[])manifestBytes.Clone();
            var idx = tampered.AsSpan().IndexOf("SwitchBoard"u8);
            Assert.True(idx >= 0);
            tampered[idx] = (byte)'s';
            File.WriteAllBytes(tamperedPath, tampered);
            var (tamperedCode, _, tamperedErr) = await RunShellAsync("/bin/sh", harnessPath, "sig", tamperedPath, validSigPath, "sb-rel-2026-01", keyPemPath, tempDir);
            Assert.NotEqual(0, tamperedCode);
            Assert.Contains("signature verification failed", tamperedErr, StringComparison.Ordinal);

            // Wrong public key must fail verification.
            var (wrongKeyCode, _, _) = await RunShellAsync("/bin/sh", harnessPath, "sig", manifestPath, validSigPath, "sb-rel-2026-01", otherKeyPemPath, tempDir);
            Assert.NotEqual(0, wrongKeyCode);

            // Wrong keyId must be refused before invoking openssl.
            var (wrongIdCode, _, wrongIdErr) = await RunShellAsync("/bin/sh", harnessPath, "sig", manifestPath, validSigPath, "other-key", keyPemPath, tempDir);
            Assert.NotEqual(0, wrongIdCode);
            Assert.Contains("Untrusted channel signing key", wrongIdErr, StringComparison.Ordinal);

            // Bad algorithm must be refused.
            var badAlgPath = Path.Combine(tempDir, "bad-alg.sig");
            File.WriteAllText(badAlgPath, Encoding.UTF8.GetString(lastValidSig!).Replace("ECDSA-P384-SHA384", "ECDSA-P256-SHA256", StringComparison.Ordinal));
            var (badAlgCode, _, badAlgErr) = await RunShellAsync("/bin/sh", harnessPath, "sig", manifestPath, badAlgPath, "sb-rel-2026-01", keyPemPath, tempDir);
            Assert.NotEqual(0, badAlgCode);
            Assert.Contains("Unsupported channel signature algorithm", badAlgErr, StringComparison.Ordinal);

            // Freshness accepts strictly future UTC and refuses equal/past or non-UTC timestamps.
            var (freshOk, _, freshOkErr) = await RunShellAsync("/bin/sh", harnessPath, "fresh", manifestPath, "2026-12-23T03:59:59");
            Assert.True(freshOk == 0, $"Expected fresh manifest to pass: {freshOkErr}");

            var (freshEqual, _, freshEqualErr) = await RunShellAsync("/bin/sh", harnessPath, "fresh", manifestPath, "2026-12-23T04:00:00");
            Assert.NotEqual(0, freshEqual);
            Assert.Contains("expired", freshEqualErr, StringComparison.OrdinalIgnoreCase);

            var nonUtcPath = Path.Combine(tempDir, "non-utc.json");
            File.WriteAllText(nonUtcPath, Encoding.UTF8.GetString(manifestBytes).Replace("+00:00", "+01:00", StringComparison.Ordinal));
            var (nonUtcCode, _, nonUtcErr) = await RunShellAsync("/bin/sh", harnessPath, "fresh", nonUtcPath, "2026-12-16T04:00:00");
            Assert.NotEqual(0, nonUtcCode);
            Assert.Contains("Invalid UTC expiration", nonUtcErr, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task InstallScriptDetectsUpgradeModeRefusesOperatorsOnUpgradeAndPassesHardenedSudoInvocation()
    {
        var root = FindRepositoryRoot();
        var scriptPath = Path.Combine(root, "release/install.sh");
        var script = File.ReadAllText(scriptPath).Replace("\r\n", "\n", StringComparison.Ordinal);

        const string beginMarker = "# --- begin install-action ---";
        const string endMarker = "# --- end install-action ---";
        var start = script.IndexOf(beginMarker, StringComparison.Ordinal);
        var end = script.IndexOf(endMarker, StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start);
        var actionSnippet = script[start..(end + endMarker.Length)];

        var (helpCode, helpOut, helpErr) = await RunShellAsync("/bin/sh", scriptPath, "--help");
        Assert.True(helpCode == 0, $"install.sh --help failed: {helpErr}");
        Assert.Contains("upgrade", helpOut, StringComparison.Ordinal);
        Assert.Contains("ops add", helpOut, StringComparison.Ordinal);

        Assert.Contains("INSTALL_BASE=\"/Library/Application Support/SwitchBoard\"", script, StringComparison.Ordinal);
        Assert.Contains("[ \"$action\" = \"upgrade\" ] && [ -n \"$operators\" ]", script, StringComparison.Ordinal);
        Assert.Contains("sudo switchboard-installer ops add", script, StringComparison.Ordinal);
        Assert.Contains("set -- \"$action\" \"$zip_path\"", script, StringComparison.Ordinal);
        Assert.Contains("if [ \"$action\" = \"install\" ]; then", script, StringComparison.Ordinal);
        Assert.Contains("/usr/bin/sudo -- \"$installer_bin\" \"$@\"", script, StringComparison.Ordinal);
        Assert.DoesNotContain("\neval ", script, StringComparison.Ordinal);
        Assert.DoesNotContain("\teval ", script, StringComparison.Ordinal);

        var tempDir = Directory.CreateTempSubdirectory("sb-install-action-").FullName;
        try
        {
            var harnessPath = Path.Combine(tempDir, "harness.sh");
            var harness = $$"""
                #!/bin/sh
                set -eu
                fail() {
                  printf '%s\n' "$1" >&2
                  exit 1
                }
                {{actionSnippet}}
                detect_install_action "$1"
                """;
            File.WriteAllText(harnessPath, harness.Replace("\r\n", "\n", StringComparison.Ordinal));

            // 1. Missing base directory -> install
            var missingBase = Path.Combine(tempDir, "missing");
            var (missingCode, missingOut, missingErr) = await RunShellAsync("/bin/sh", harnessPath, missingBase);
            Assert.True(missingCode == 0, missingErr);
            Assert.Equal("install\n", missingOut);

            // 2. Existing base directory without 'current' -> install
            var emptyBase = Path.Combine(tempDir, "empty");
            Directory.CreateDirectory(emptyBase);
            var (emptyCode, emptyOut, emptyErr) = await RunShellAsync("/bin/sh", harnessPath, emptyBase);
            Assert.True(emptyCode == 0, emptyErr);
            Assert.Equal("install\n", emptyOut);

            // 3. Valid 'current' symlink pointing at a release directory -> upgrade
            var installedBase = Path.Combine(tempDir, "installed");
            var releaseDir = Path.Combine(installedBase, "releases", "1.0.0-alpha.9");
            Directory.CreateDirectory(releaseDir);
            File.CreateSymbolicLink(Path.Combine(installedBase, "current"), releaseDir);
            var (upgradeCode, upgradeOut, upgradeErr) = await RunShellAsync("/bin/sh", harnessPath, installedBase);
            Assert.True(upgradeCode == 0, upgradeErr);
            Assert.Equal("upgrade\n", upgradeOut);

            // 4. Dangling 'current' symlink -> fail closed with repair/uninstall guidance
            var danglingBase = Path.Combine(tempDir, "dangling");
            Directory.CreateDirectory(danglingBase);
            File.CreateSymbolicLink(Path.Combine(danglingBase, "current"), Path.Combine(danglingBase, "releases", "missing"));
            var (danglingCode, _, danglingErr) = await RunShellAsync("/bin/sh", harnessPath, danglingBase);
            Assert.NotEqual(0, danglingCode);
            Assert.Contains("repair", danglingErr, StringComparison.Ordinal);
            Assert.Contains("uninstall", danglingErr, StringComparison.Ordinal);

            // 5. Non-symlink 'current' entry -> fail closed
            var regularBase = Path.Combine(tempDir, "regular");
            Directory.CreateDirectory(regularBase);
            File.WriteAllText(Path.Combine(regularBase, "current"), "not-a-link");
            var (regularCode, _, regularErr) = await RunShellAsync("/bin/sh", harnessPath, regularBase);
            Assert.NotEqual(0, regularCode);
            Assert.Contains("Unexpected non-symlink entry", regularErr, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunShellAsync(string fileName, params string[] args)
    {
        var start = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in args)
        {
            start.ArgumentList.Add(arg);
        }

        using var process = Process.Start(start) ?? throw new InvalidOperationException($"Could not start {fileName}.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await Task.WhenAll(process.WaitForExitAsync(), stdout, stderr).WaitAsync(TimeSpan.FromSeconds(15));
        return (process.ExitCode, await stdout, await stderr);
    }
}
