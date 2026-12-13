using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using SwitchBoard.Release;
using static SwitchBoard.Installer.Layout.InstallerLayout;

namespace SwitchBoard.Installer.Tests;

// SECURITY INVARIANT: PRES-ROOT-PLACEMENT & INV-ROOT-CLOSED-CONFIG & INV-NO-PRIV-DOWNLOADS
public sealed class MacSystemOfflineVerifyTests : IDisposable
{
    private const string HomebrewEngine = "/opt/homebrew/bin/mihomo";
    private const string ValidYaml = """
        mixed-port: 7890
        allow-lan: false
        bind-address: "127.0.0.1"
        mode: rule
        ipv6: false
        log-level: info
        geo-auto-update: false
        geodata-mode: false
        rules:
          - "MATCH,DIRECT"
        """;

    private readonly string _root = Path.Combine("/private/tmp", "sb-offver-" + Guid.NewGuid().ToString("N")[..12]);
    private readonly InstallerLayout _layout;
    private readonly SandboxSystem _system;
    private readonly string _enginePath;

    public MacSystemOfflineVerifyTests()
    {
        Directory.CreateDirectory(_root);
        _layout = new InstallerLayout(_root);
        _system = new SandboxSystem(_root);
        var version = ReleaseVersion.Parse("1.0.0").Value;
        var engineDir = _layout.ReleaseDir(version) + "/engine";
        _system.EnsureDirectory(engineDir, Modes.PrivateDir, RootUser, WheelGroup);
        _system.EnsureDirectory(_layout.EngineDir, Modes.PrivateDir, RootUser, WheelGroup);
        _system.EnsureDirectory(_layout.EngineRevisionsDir, Modes.PrivateDir, RootUser, WheelGroup);
        _system.EnsureDirectory(_layout.EngineGeodataDir, Modes.PrivateDir, RootUser, WheelGroup);
        _enginePath = engineDir + "/mihomo";
        _system.PlaceFileAtomically(_enginePath, "fixture-engine"u8, Modes.PublicDir, RootUser, WheelGroup);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    private void InstallActiveRevision(long revision, string yaml)
    {
        var dir = FormattableString.Invariant($"{_layout.EngineRevisionsDir}/rev-{revision}");
        _system.EnsureDirectory(dir, Modes.PrivateDir, RootUser, WheelGroup);
        var bytes = Encoding.UTF8.GetBytes(yaml);
        var digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
        var configPath = dir + "/config.yaml";
        _system.PlaceFileAtomically(configPath, bytes, Modes.PrivateFile, RootUser, WheelGroup);
        _system.PlaceFileAtomically(dir + "/sha256", Encoding.ASCII.GetBytes(digest), Modes.PrivateFile, RootUser, WheelGroup);
        _system.SetSymlinkAtomically(_layout.ActiveConfigPath, configPath);
    }

    [Fact]
    public void AbsentActiveConfigSucceedsWithoutInvokingSandbox()
    {
        var invoked = false;
        var verifier = new MacSystem.OfflineConfigVerifier(_system, _layout, (_, _) => invoked = true);
        verifier.Verify(_enginePath, _layout.ActiveConfigPath);
        Assert.False(invoked);
    }

    [Fact]
    public void SymlinkedActiveRevisionStagesPrivateSnapshotUnderEngineDirAndCleansUp()
    {
        InstallActiveRevision(7, ValidYaml);
        string? capturedExe = null;
        string[]? capturedArgs = null;
        string? observedScratch = null;
        string? observedSnapshot = null;

        var verifier = new MacSystem.OfflineConfigVerifier(_system, _layout, (exe, args) =>
        {
            capturedExe = exe;
            capturedArgs = args;
            observedScratch = args[4];
            observedSnapshot = File.ReadAllText(args[7]);
            Assert.StartsWith(_layout.EngineDir + "/verify-", observedScratch, StringComparison.Ordinal);
            Assert.False(Directory.Exists(_layout.StateDir));
        });

        verifier.Verify(_enginePath, _layout.ActiveConfigPath);

        Assert.Equal("/usr/bin/sandbox-exec", capturedExe);
        Assert.NotNull(capturedArgs);
        Assert.Equal("-t", capturedArgs![5]);
        Assert.Equal("-f", capturedArgs[6]);
        Assert.Equal(ValidYaml, observedSnapshot);
        Assert.NotNull(observedScratch);
        Assert.False(Directory.Exists(observedScratch));
    }

    [Fact]
    public void RequiredGeodataAndAsnAliasAreStagedIntoScratchAndMissingGeodataFailsClosed()
    {
        var geoYaml = ValidYaml.Replace(
            "- \"MATCH,DIRECT\"",
            "- \"GEOIP,CN,DIRECT\"\n  - \"GEOSITE,cn,DIRECT\"\n  - \"IP-ASN,13335,DIRECT\"\n  - \"MATCH,DIRECT\"",
            StringComparison.Ordinal);
        InstallActiveRevision(1, geoYaml);

        var verifier = new MacSystem.OfflineConfigVerifier(_system, _layout, (_, _) =>
            throw new InvalidOperationException("Must not run engine when geodata is absent."));
        Assert.Throws<IOException>(() => verifier.Verify(_enginePath, _layout.ActiveConfigPath));

        _system.PlaceFileAtomically(_layout.EngineGeodataDir + "/country.mmdb", "mmdb"u8, Modes.PrivateFile, RootUser, WheelGroup);
        _system.PlaceFileAtomically(_layout.EngineGeodataDir + "/geosite.dat", "site"u8, Modes.PrivateFile, RootUser, WheelGroup);
        _system.PlaceFileAtomically(_layout.EngineGeodataDir + "/asn.mmdb", "asn"u8, Modes.PrivateFile, RootUser, WheelGroup);

        string[]? stagedFiles = null;
        string? scratchPath = null;
        var presentVerifier = new MacSystem.OfflineConfigVerifier(_system, _layout, (_, args) =>
        {
            scratchPath = args[4];
            stagedFiles = Directory.GetFiles(scratchPath).Select(Path.GetFileName).Order(StringComparer.Ordinal).ToArray()!;
            Assert.Equal("asn"u8.ToArray(), File.ReadAllBytes(Path.Combine(scratchPath, "GeoLite2-ASN.mmdb")));
        });

        presentVerifier.Verify(_enginePath, _layout.ActiveConfigPath);
        Assert.NotNull(stagedFiles);
        Assert.Equal(["GeoLite2-ASN.mmdb", "active.yaml", "country.mmdb", "geosite.dat"], stagedFiles);
        Assert.False(Directory.Exists(scratchPath));
    }

    [Fact]
    public void RegularFileOrEscapingSymlinkOrTamperedDigestOrForbiddenYamlIsRefused()
    {
        var verifier = new MacSystem.OfflineConfigVerifier(_system, _layout, (_, _) =>
            throw new InvalidOperationException("Must not run sandbox on unsafe active config."));

        // Regular file at active.yaml (not a revision symlink)
        _system.PlaceFileAtomically(_layout.ActiveConfigPath, Encoding.UTF8.GetBytes(ValidYaml), Modes.PrivateFile, RootUser, WheelGroup);
        Assert.Throws<IOException>(() => verifier.Verify(_enginePath, _layout.ActiveConfigPath));
        _system.DeleteFileNoFollow(_layout.ActiveConfigPath);

        // Symlink escaping revisions directory
        var escaped = _layout.EngineDir + "/outside.yaml";
        _system.PlaceFileAtomically(escaped, Encoding.UTF8.GetBytes(ValidYaml), Modes.PrivateFile, RootUser, WheelGroup);
        _system.SetSymlinkAtomically(_layout.ActiveConfigPath, escaped);
        Assert.Throws<IOException>(() => verifier.Verify(_enginePath, _layout.ActiveConfigPath));
        _system.DeleteFileNoFollow(_layout.ActiveConfigPath);

        // Tampered digest pin
        InstallActiveRevision(2, ValidYaml);
        _system.PlaceFileAtomically(_layout.EngineRevisionsDir + "/rev-2/sha256",
            Encoding.ASCII.GetBytes(new string('0', 64)), Modes.PrivateFile, RootUser, WheelGroup);
        Assert.Throws<IOException>(() => verifier.Verify(_enginePath, _layout.ActiveConfigPath));

        // Forbidden YAML key even with matching digest
        InstallActiveRevision(3, ValidYaml + "\nexternal-controller: \"127.0.0.1:9090\"\n");
        Assert.Throws<IOException>(() => verifier.Verify(_enginePath, _layout.ActiveConfigPath));
    }

    private sealed class HomebrewFactAttribute : FactAttribute
    {
        public HomebrewFactAttribute()
        {
            if (!File.Exists(HomebrewEngine))
            {
                Skip = "The local Homebrew mihomo executable is unavailable.";
            }
        }
    }

    [HomebrewFact]
    public void RealSandboxedMihomoValidatesSymlinkedActiveRevisionWithProviderAndCleansScratch()
    {
        var realBytes = File.ReadAllBytes(HomebrewEngine);
        _system.PlaceFileAtomically(_enginePath, realBytes, Modes.PublicDir, RootUser, WheelGroup);
        var ruleDir = _layout.EngineProvidersDir + "/rule";
        _system.EnsureDirectory(ruleDir, Modes.PrivateDir, RootUser, WheelGroup);
        var providerFile = ruleDir + "/sample.yaml";
        _system.PlaceFileAtomically(providerFile, "payload:\n  - DOMAIN,sample.example.test\n"u8, Modes.PrivateFile, RootUser, WheelGroup);
        var yamlWithProvider = $"""
            mixed-port: 7890
            allow-lan: false
            bind-address: "127.0.0.1"
            mode: rule
            ipv6: false
            log-level: info
            geo-auto-update: false
            geodata-mode: false
            rule-providers:
              sample:
                type: file
                behavior: classical
                format: yaml
                path: "{_system.PhysicalPath(providerFile)}"
            rules:
              - "RULE-SET,sample,DIRECT"
              - "MATCH,DIRECT"
            """;
        InstallActiveRevision(1, yamlWithProvider);

        var verifier = new MacSystem.OfflineConfigVerifier(
            _system,
            _layout,
            (exe, args, env) => MacSystem.RunWithEnvironment(exe, env, args));
        verifier.Verify(_enginePath, _layout.ActiveConfigPath);

        var leftover = Directory.GetDirectories(_layout.EngineDir, "verify-*");
        Assert.Empty(leftover);
    }
}
