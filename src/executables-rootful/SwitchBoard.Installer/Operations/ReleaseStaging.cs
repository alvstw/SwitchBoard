using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Installer.Layout;
using SwitchBoard.Installer.System;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Mihomo;
using SwitchBoard.Release;
using static SwitchBoard.Installer.Layout.InstallerLayout;
using static SwitchBoard.Installer.Operations.InstallerStateStore;

namespace SwitchBoard.Installer.Operations;

public sealed record InstallerOptions(
    string? SourcePath = null,
    string? Version = null,
    bool TrustSystemCa = false,
    bool ResetEngineBinary = false,
    bool NonInteractive = false,
    IReadOnlyList<string>? OperatorUsers = null);

internal sealed class ReleaseStaging(ISystem system, InstallerLayout layout, TimeProvider clock, ReleaseTrustRing? ring)
{
    internal const int MaxBinary = 256 * 1024 * 1024;
    private static string Rid => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.Arm64 => MihomoReleaseCatalog.Arm64RuntimeIdentifier,
        Architecture.X64 => MihomoReleaseCatalog.X64RuntimeIdentifier,
        _ => throw new PlatformNotSupportedException(),
    };

    internal static string Hash(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Only a rehearsal with no external input may synthesize a bundle.
    internal (InstalledRelease Release, long? ManifestSequence, IReleasePackageReader? Package) Verify(
        InstallerOptions options, ReleaseState? installed, UpdatePolicy policy)
    {
        long? manifestSequence = null;
        ReleaseVersion version;
        ReleaseVersion oldest;
        BundleArtifactRecord artifact;
        IReleasePackageReader? package = null;
        try
        {
            if (Synthetic(options))
            {
                version = Require(ReleaseVersion.Parse(options.Version ?? (installed is null
                    ? "1.0.0" : $"1.0.{installed.Current.ParsedVersion().Patch + 1}")));
                oldest = Require(ReleaseVersion.Parse("0.0.0"));
                artifact = Fixture(version);
            }
            else
            {
                var trusted = system switch
                {
                    MacSystem mac => mac.ReadTrustRing(),
                    { IsSandbox: true } => ring ?? Require(PinnedReleaseTrust.CreateCompiledTrustRing()),
                    _ => throw new InstallerFailure(new SecurityViolationError("No pinned release signing key is available.")),
                };
                package = ReleasePackageReader.Open(system, Source(options));
                var manifest = Require(ReleaseSignatureVerifier.VerifyBundleManifest(
                    package.ReadManifestBytes(), package.ReadSignatureBytes(), trusted));
                Require(manifest.ValidateSequence(installed?.LastManifestSequence));
                manifestSequence = manifest.ManifestSequence;
                if (manifest.Artifact.RuntimeIdentifier != Rid ||
                    options.Version is not null && manifest.Version.ToString() != options.Version)
                {
                    throw new InstallerFailure(new SecurityViolationError("The release version or runtime does not match."));
                }

                version = manifest.Version;
                oldest = manifest.OldestUpgradable;
                artifact = manifest.Artifact;
            }

            // SECURITY INVARIANT: INV-SIGNED-RELEASES
            // Fresh installs initialize channel subscription from the verified release's natural channel while
            // still refusing dev builds; upgrades strictly enforce the persisted channel subscription.
            var channel = installed is null ? version.NaturalChannel : policy.Channel;
            if (!ReleaseChannelPolicy.Accepts(channel, version))
            {
                throw new InstallerFailure(new ForbiddenError("Release is outside the subscribed channel."));
            }

            var current = installed?.Current.Engine.Validate();
            if (installed is not null)
            {
                Require(ReleaseChannelPolicy.ValidateUpgradeEligibility(installed.Current.ParsedVersion(), version, oldest, policy.Channel));
                if (options.NonInteractive && (policy.Mode != UpdateMode.AutoApply || options.ResetEngineBinary))
                {
                    throw new InstallerFailure(new ForbiddenError("Unattended upgrades require AutoApply and cannot reset the engine."));
                }
            }

            var decision = EngineUpgradePolicy.Evaluate(current, artifact.EngineVersion, options.ResetEngineBinary,
                options.NonInteractive, activeConfigCompatibleWithTargetEngine: true);
            if (decision.Action == EngineUpgradeAction.BlockIncompatibleOverride)
            {
                throw new InstallerFailure(new BusinessRuleError(decision.Reason));
            }

            var engine = decision.Action == EngineUpgradeAction.PreserveAdminOverride ? current! : Bundled(artifact);
            return (new InstalledRelease(version.ToString(), artifact, EngineBinaryStateDocument.From(engine)), manifestSequence, package);
        }
        catch
        {
            package?.Dispose();
            throw;
        }
    }

    internal EngineBinaryState Bundled(BundleArtifactRecord artifact) =>
        Require(EngineBinaryState.Create(EngineBinarySource.Bundled, artifact.EngineBinarySha256Hex,
            artifact.EngineVersion, artifact.EngineVersion, clock.GetUtcNow()));

    internal string? ExternalSourcePath(InstallerOptions options) => Synthetic(options) ? null : Source(options);

    internal static string MissingSourceMessage(bool isUpgrade) => isUpgrade
        ? "Missing release archive or bundle path. Run 'switchboard upgrade' as your normal user, or pass a verified .zip path: sudo switchboard-installer upgrade <PATH>."
        : "Missing release archive or bundle path. Run install from an unpacked SwitchBoard release bundle, or pass a verified .zip path: sudo switchboard-installer install <PATH>.";

    internal static bool HasDefaultBundleManifest(ISystem system, string baseDirectory) =>
        HasDefaultBundleManifest(system.IsExternalRegularFile, baseDirectory);

    internal static bool HasDefaultBundleManifest(Func<string, bool> isRegularFile, string baseDirectory)
    {
        try
        {
            var defaultDir = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(baseDirectory, "..")));
            return isRegularFile(Path.Combine(defaultDir, BundleManifest.FileName));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    internal void EnsureDefaultSourcePresentIfOmitted(InstallerOptions options, bool isUpgrade)
    {
        if (!Synthetic(options) && options.SourcePath is null && !HasDefaultBundleManifest(system, AppContext.BaseDirectory))
        {
            throw new InstallerFailure(new InvalidValueError(MissingSourceMessage(isUpgrade)));
        }
    }

    internal bool IsSynthetic(InstallerOptions options) => Synthetic(options);

    private bool Synthetic(InstallerOptions options) => system.IsSandbox && options.SourcePath is null;

    private static string Source(InstallerOptions options) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(
        options.SourcePath ?? Path.Combine(AppContext.BaseDirectory, "..")));

    private static byte[] FixtureFile(string name, string version) =>
        Encoding.UTF8.GetBytes($"SwitchBoard sandbox only\n{name}\n{version}\n");

    private static BundleArtifactRecord Fixture(ReleaseVersion version)
    {
        var text = version.ToString();
        var engine = FixtureFile("engine/mihomo", text);
        var descriptor = Rid == MihomoReleaseCatalog.Arm64RuntimeIdentifier ? MihomoReleaseCatalog.Arm64 : MihomoReleaseCatalog.X64;
        return new(Rid,
            Hash(FixtureFile("bin/switchboard-installer", text)), Hash(FixtureFile("bin/switchboard-root", text)),
            Hash(FixtureFile("bin/switchboard-daemon", text)), Hash(FixtureFile("bin/switchboard", text)),
            descriptor.Version, descriptor.ArchiveSha256Hex, Hash(engine), engine.Length);
    }

    private static (string Name, string Pin)[] Files(BundleArtifactRecord artifact) =>
    [
        ("bin/switchboard-root", artifact.RootBinarySha256Hex),
        ("bin/switchboard-daemon", artifact.DaemonBinarySha256Hex),
        ("bin/switchboard", artifact.CliBinarySha256Hex),
        ("bin/switchboard-installer", artifact.InstallerBinarySha256Hex),
        ("engine/mihomo", artifact.EngineBinarySha256Hex),
    ];

    internal string DirectoryOf(InstalledRelease release) => layout.ReleaseDir(release.ParsedVersion());
    internal string EnginePath(InstalledRelease release) => DirectoryOf(release) + "/engine/" +
        (release.Engine.Source == EngineBinarySource.Bundled ? "mihomo" : "override-" + release.Engine.PinnedSha256Hex);

    internal void Stage(
        InstallerOptions options,
        InstalledRelease target,
        InstalledRelease? previous,
        IReleasePackageReader? package,
        string stagingName,
        bool requireCurrentCatalog = true)
    {
        var stagingDir = layout.ReleasesDir + "/" + stagingName;
        system.EnsureDirectory(stagingDir + "/bin", Modes.PublicDir, RootUser, WheelGroup);
        system.EnsureDirectory(stagingDir + "/engine", Modes.PrivateDir, RootUser, WheelGroup);
        system.EnsureDirectory(stagingDir + "/launchd", Modes.PrivateDir, RootUser, WheelGroup);

        foreach (var (name, pin) in Files(target.Artifact))
        {
            var bytes = Synthetic(options) ? FixtureFile(name, target.Version)
                : (package ?? throw new InvalidOperationException("Missing verified release package.")).ReadPayloadFile(name, MaxBinary);
            PlaceBinary(stagingDir + "/" + name, bytes, pin);
        }

        if (target.Artifact.DashboardAssets is { } assets)
        {
            RequireDashboardBundle(assets);
            var reader = package ?? throw new InvalidOperationException("Missing verified release package.");
            var createdDirs = new HashSet<string>(StringComparer.Ordinal);
            foreach (var asset in assets.OrderByDescending(a =>
                string.Equals(a.RelativePath, "dashboard/index.html", StringComparison.Ordinal)))
            {
                var name = asset.RelativePath;
                for (var slash = name.IndexOf('/'); slash >= 0; slash = name.IndexOf('/', slash + 1))
                {
                    var relDir = name[..slash];
                    if (createdDirs.Add(relDir))
                    {
                        system.EnsureDirectory(stagingDir + "/" + relDir, Modes.PublicDir, RootUser, WheelGroup);
                    }
                }

                var bytes = ReadAssetFromPackage(reader, asset);
                var destination = stagingDir + "/" + name;
                system.PlaceFileAtomically(destination, bytes, Modes.PublicFile, RootUser, WheelGroup);
                ValidateAssetBytes(system.ReadFileBounded(destination, BundleManifest.MaxAssetBytes), asset);
            }
        }

        if (target.Engine.Source == EngineBinarySource.AdminOverride)
        {
            var relEngine = "engine/override-" + target.Engine.PinnedSha256Hex;
            PlaceBinary(stagingDir + "/" + relEngine, system.ReadFileBounded(EnginePath(previous!), MaxBinary),
                target.Engine.PinnedSha256Hex);
        }

        VerifyInstalledAt(stagingDir, target, requireCurrentCatalog, repairPermissions: false);
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Recheck the entire allowlist before using any path,
    // including when the records came from installed state instead of the manifest parser.
    private static void RequireDashboardBundle(IReadOnlyList<ReleaseAssetRecord> assets)
    {
        // DarwinFiles removes at most 64 levels below BaseDir. Allow for releases/<version> and the file.
        const int maxSeparators = 64 - 3;
        if (!BundleManifest.IsValidDashboardBundle(assets) ||
            assets.Any(asset => asset.RelativePath.Count(c => c == '/') > maxSeparators))
        {
            throw new InstallerFailure(new SecurityViolationError("Invalid dashboard asset list."));
        }
    }

    private static byte[] ReadAssetFromPackage(IReleasePackageReader reader, ReleaseAssetRecord asset)
    {
        var bytes = reader.ReadPayloadFile(asset.RelativePath, BundleManifest.MaxAssetBytes);
        if (bytes.Length != asset.SizeBytes || Hash(bytes) != asset.Sha256Hex)
        {
            throw new InstallerFailure(new SecurityViolationError("Dashboard asset size or digest mismatch."));
        }

        return bytes;
    }

    private static void ValidateAssetBytes(byte[] bytes, ReleaseAssetRecord asset)
    {
        if (bytes.Length != asset.SizeBytes || Hash(bytes) != asset.Sha256Hex)
        {
            throw new InstallerFailure(new SecurityViolationError("Dashboard asset size or digest mismatch."));
        }
    }

    // SECURITY INVARIANT: INV-ENGINE-PINNED. Hash the bounded snapshot and the placed executable.
    private void PlaceBinary(string destination, byte[] bytes, string pin)
    {
        CheckBinary(bytes, pin);
        system.PlaceFileAtomically(destination, bytes, Modes.PublicDir, RootUser, WheelGroup);
        CheckBinary(system.ReadFileBounded(destination, MaxBinary), pin);
    }

    internal void VerifyPublishedBinary(string path, string pin) =>
        CheckBinary(system.ReadFileBounded(path, MaxBinary), pin);

    internal void VerifySelectedEngine(InstalledRelease release)
    {
        var releaseDir = DirectoryOf(release);
        if (!system.HasOwnedPrivateDirectory(releaseDir + "/engine"))
        {
            throw new IOException($"Engine directory for release {release.Version} has unexpected ownership or permissions.");
        }

        var path = EnginePath(release);
        if (!system.HasPermissions(path, Modes.PublicDir, RootUser, WheelGroup))
        {
            throw new IOException("Selected engine binary permissions drifted. Run repair first.");
        }

        var bytes = system.ReadFileBounded(path, MaxBinary);
        CheckBinary(bytes, release.Engine.PinnedSha256Hex);
        if (release.Engine.Source == EngineBinarySource.Bundled &&
            (release.Artifact.RuntimeIdentifier != Rid || release.Artifact.EngineBinarySizeBytes != bytes.Length))
        {
            throw new InstallerFailure(new SecurityViolationError("Bundled engine size or runtime mismatch."));
        }
    }

    internal void VerifyCandidateBytes(byte[] bytes, string pin) => CheckBinary(bytes, pin);

    private void CheckBinary(byte[] bytes, string pin)
    {
        if (bytes.Length == 0 || Hash(bytes) != pin)
        {
            throw new InstallerFailure(new SecurityViolationError("Executable digest mismatch."));
        }

        if (!system.IsSandbox && (bytes.Length < 32 || BinaryPrimitives.ReadUInt32LittleEndian(bytes) != 0xFEEDFACF ||
            BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(4)) != (Rid == "osx-arm64" ? 0x0100000Cu : 0x01000007u) ||
            BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(12)) != 2))
        {
            throw new InstallerFailure(new SecurityViolationError("Expected a native Mach-O executable for this Mac."));
        }
    }

    internal void VerifyInstalled(InstalledRelease release, bool requireCurrentCatalog = false, bool repairPermissions = false) =>
        VerifyInstalledAt(DirectoryOf(release), release, requireCurrentCatalog, repairPermissions);

    private void VerifyInstalledAt(string releaseDir, InstalledRelease release, bool requireCurrentCatalog, bool repairPermissions)
    {
        var artifact = release.Artifact;
        if (artifact.DashboardAssets is { } precheckAssets)
        {
            RequireDashboardBundle(precheckAssets);
        }

        if (repairPermissions)
        {
            system.EnsureDirectory(releaseDir, Modes.PublicDir, RootUser, WheelGroup);
            system.EnsureDirectory(releaseDir + "/bin", Modes.PublicDir, RootUser, WheelGroup);
            system.EnsureDirectory(releaseDir + "/engine", Modes.PrivateDir, RootUser, WheelGroup);
            system.EnsureDirectory(releaseDir + "/launchd", Modes.PrivateDir, RootUser, WheelGroup);
        }
        else if (!system.HasOwnedPrivateDirectory(releaseDir + "/engine") ||
            !system.HasOwnedPrivateDirectory(releaseDir + "/launchd"))
        {
            throw new IOException($"Release {release.Version} private directories have unexpected ownership or permissions.");
        }

        foreach (var (name, pin) in Files(artifact))
        {
            var bytes = VerifyFile(releaseDir + "/" + name, MaxBinary, Modes.PublicDir, content => CheckBinary(content, pin), repairPermissions);
            if (name == "engine/mihomo")
            {
                if (artifact.RuntimeIdentifier != Rid || artifact.EngineBinarySizeBytes != bytes.Length)
                {
                    throw new InstallerFailure(new SecurityViolationError("Bundled engine size or runtime mismatch."));
                }

                // SECURITY INVARIANT: INV-ENGINE-PINNED
                // Fresh installs and synthetic rehearsals enforce the installer's compiled MihomoReleaseCatalog.
                // Signed upgrades authenticated by compiled PinnedReleaseTrust (ECDSA-P384-SHA384) trust the signed
                // manifest's dual engine pins so an older installed installer can upgrade across future mihomo bumps.
                if (!MihomoReleaseCatalog.IsSha256Hex(artifact.EngineArchiveSha256Hex) ||
                    string.IsNullOrWhiteSpace(artifact.EngineVersion))
                {
                    throw new InstallerFailure(new SecurityViolationError("Bundled engine release metadata is invalid."));
                }

                if (requireCurrentCatalog)
                {
                    var binary = Require(MihomoReleaseCatalog.CreateBinaryPin(Rid, pin, artifact.EngineBinarySizeBytes));
                    if (binary.ArchiveSha256Hex != artifact.EngineArchiveSha256Hex || binary.Version != artifact.EngineVersion)
                    {
                        throw new InstallerFailure(new SecurityViolationError("Engine release differs from the pinned catalog."));
                    }

                    Require(MihomoReleaseCatalog.VerifyBinaryPin(binary, Hash(bytes), bytes.Length));
                }
            }
        }

        if (release.Engine.Source == EngineBinarySource.AdminOverride)
        {
            VerifyFile(
                releaseDir + "/engine/override-" + release.Engine.PinnedSha256Hex,
                MaxBinary,
                Modes.PublicDir,
                content => CheckBinary(content, release.Engine.PinnedSha256Hex),
                repairPermissions);
        }

        if (artifact.DashboardAssets is { } assets)
        {
            var repairedDirs = new HashSet<string>(StringComparer.Ordinal);
            foreach (var asset in assets)
            {
                if (repairPermissions)
                {
                    for (var slash = asset.RelativePath.IndexOf('/'); slash >= 0; slash = asset.RelativePath.IndexOf('/', slash + 1))
                    {
                        var relDir = asset.RelativePath[..slash];
                        if (repairedDirs.Add(relDir))
                        {
                            system.EnsureDirectory(releaseDir + "/" + relDir, Modes.PublicDir, RootUser, WheelGroup);
                        }
                    }
                }

                VerifyFile(
                    releaseDir + "/" + asset.RelativePath,
                    BundleManifest.MaxAssetBytes,
                    Modes.PublicFile,
                    bytes => ValidateAssetBytes(bytes, asset),
                    repairPermissions);
            }
        }
    }

    private byte[] VerifyFile(string path, int maxBytes, int requiredMode, Action<byte[]> validateContent, bool repairPermissions)
    {
        var bytes = system.ReadFileBounded(path, maxBytes);
        validateContent(bytes);
        if (!system.HasPermissions(path, requiredMode, RootUser, WheelGroup))
        {
            if (!repairPermissions)
            {
                throw new IOException("Installed file permissions drifted. Run repair first.");
            }

            system.PlaceFileAtomically(path, bytes, requiredMode, RootUser, WheelGroup);
            var readBack = system.ReadFileBounded(path, maxBytes);
            validateContent(readBack);
            if (!system.HasPermissions(path, requiredMode, RootUser, WheelGroup))
            {
                throw new IOException("Installed file permissions could not be repaired.");
            }

            return readBack;
        }

        return bytes;
    }
}
