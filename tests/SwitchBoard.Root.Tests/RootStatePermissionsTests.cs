using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Release;
using SwitchBoard.Root.Ipc;
using SwitchBoard.Root.Layout;
using SwitchBoard.Root.MacOS.SystemProxy;
using SwitchBoard.Root.Storage;
using SwitchBoard.Root.Updates;

namespace SwitchBoard.Root.Tests;

public sealed class RootStatePermissionsTests : IDisposable
{
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode GroupReadableFile = PrivateFile | UnixFileMode.GroupRead;
    private const UnixFileMode StateDirectory = GroupReadableFile | UnixFileMode.UserExecute | UnixFileMode.GroupExecute;
    private const string Rid = "osx-arm64";
    private static readonly DateTimeOffset Instant = new(2026, 10, 1, 12, 0, 0, TimeSpan.Zero);
    private readonly RootTestDirectory _sandbox = new();
    private readonly RootLayout _layout;

    public RootStatePermissionsTests() => _layout = new(_sandbox.Path);

    public void Dispose() => _sandbox.Dispose();

    [Fact]
    public void EnsureStateDirectoryCreatesAndRestoresGroupReadAndTraversal()
    {
        var files = _sandbox.Files;
        files.EnsureStateDirectory(_layout.StateDir);
        Assert.Equal(StateDirectory, File.GetUnixFileMode(_layout.StateDir));

        File.SetUnixFileMode(_layout.StateDir, PrivateFile | UnixFileMode.UserExecute);
        files.EnsureStateDirectory(_layout.StateDir);
        Assert.Equal(StateDirectory, File.GetUnixFileMode(_layout.StateDir));
    }

    [Fact]
    public void SavingRevisionOutcomeKeepsTheRecordPrivateAndTheStateDirectoryGroupReadable()
    {
        var files = _sandbox.Files;
        files.EnsureStateDirectory(_layout.StateDir);
        var store = new RevisionStore(_layout, files);

        store.SaveOutcome(new RevisionOutcomeRecord(2, 1, 3, "Committed", Instant));

        Assert.Equal(StateDirectory, File.GetUnixFileMode(_layout.StateDir));
        Assert.Equal(PrivateFile, File.GetUnixFileMode(_layout.RevisionStatePath));
    }

    [Fact]
    public void SavingEngineRunStateKeepsTheRecordPrivateAndTheStateDirectoryGroupReadable()
    {
        var files = _sandbox.Files;
        files.EnsureStateDirectory(_layout.StateDir);
        var store = new EngineRunStateStore(_layout, files);

        store.Save(true, Instant);

        Assert.Equal(StateDirectory, File.GetUnixFileMode(_layout.StateDir));
        Assert.Equal(PrivateFile, File.GetUnixFileMode(_layout.EngineRunStatePath));
    }

    [Fact]
    public void ApplyingSystemProxyKeepsTheJournalPrivateAndTheStateDirectoryGroupReadable()
    {
        var files = _sandbox.Files;
        files.EnsureStateDirectory(_layout.StateDir);
        var reconciler = new SystemProxyReconciler(new ProxyBackend(), files);

        reconciler.Apply(8080, null, [], 1, new FixedClock());

        Assert.Equal(StateDirectory, File.GetUnixFileMode(_layout.StateDir));
        Assert.Equal(PrivateFile, File.GetUnixFileMode(_layout.SystemProxyJournalPath));
    }

    [Theory]
    [InlineData(GroupReadableFile, GroupReadableFile)]
    [InlineData(PrivateFile, PrivateFile)]
    [InlineData(PrivateFile, GroupReadableFile)]
    [InlineData(GroupReadableFile, PrivateFile)]
    public void VerifierAcceptsPrivateOrGroupReadableMetadata(UnixFileMode releaseMode, UnixFileMode policyMode)
    {
        var verify = PrepareSignedUpdate();
        File.SetUnixFileMode(_layout.ReleaseStatePath, releaseMode);
        File.SetUnixFileMode(_layout.UpdatePolicyPath, policyMode);

        Assert.Equal(new VerifiedUpdateHandoff(ReleaseVersion.Parse("1.2.0").Value, Artifact("1.2.0"), 11),
            verify().Value);
    }

    [Theory]
    [InlineData("release-state.json", GroupReadableFile | UnixFileMode.OtherRead)]
    [InlineData("release-state.json", GroupReadableFile | UnixFileMode.GroupWrite)]
    [InlineData("update-policy.json", GroupReadableFile | UnixFileMode.OtherRead)]
    [InlineData("update-policy.json", GroupReadableFile | UnixFileMode.GroupWrite)]
    public void VerifierRefusesWorldReadableOrGroupWritableMetadata(string fileName, UnixFileMode mode)
    {
        var verify = PrepareSignedUpdate();
        Assert.True(verify().IsSuccess);

        File.SetUnixFileMode(Path.Combine(_layout.StateDir, fileName), mode);

        Assert.IsType<SecurityViolationError>(verify().Error);
    }

    private Func<Result<VerifiedUpdateHandoff>> PrepareSignedUpdate()
    {
        var files = _sandbox.Files;
        var installed = BundleArtifact();
        var engine = new EngineBinaryDocument(1, EngineBinarySource.Bundled, installed.EngineBinarySha256Hex,
            installed.EngineVersion, installed.EngineVersion, Instant);
        var slot = new ReleaseSlot("1.1.0", installed, engine);
        files.Write(_layout.ReleaseStatePath, new ReleaseState(1, slot, null, Instant, 10),
            RootJsonContext.Default.ReleaseState);
        files.Write(_layout.UpdatePolicyPath, new UpdatePolicyDocument(1, ReleaseChannel.Stable,
            UpdateMode.DownloadAndNotify, Instant), ReleaseJsonContext.Default.UpdatePolicyDocument);

        var document = new ChannelManifestDocument(2, "1.2.0", ReleaseChannel.Stable, "1.0.0", Instant.AddHours(-1),
            11, Instant.AddHours(1), [Artifact("1.2.0")]);
        var manifest = JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ChannelManifestDocument);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ring = PinnedReleaseTrust.CreatePinnedTrustRing("active", key.ExportSubjectPublicKeyInfoPem()).Value;
        var signature = ReleaseSignatureVerifier.SignManifestForTooling(manifest, "active", key).Value;
        var verifier = new DetachedUpdaterVerifier(_layout, files, new FixedClock(), ring);
        return () => verifier.Verify(manifest, signature, Rid);
    }

    private static BundleArtifactRecord BundleArtifact() =>
        new(Rid, new('b', 64), new('c', 64), new('d', 64), new('e', 64), "1.19.0", new('f', 64), new('1', 64), 4096);

    private static ChannelArtifactRecord Artifact(string version) =>
        new($"switchboard-{version}-{Rid}.zip", 8192, new('a', 64),
            $"{PinnedReleaseTrust.DefaultDownloadUrlPrefix}v{version}/switchboard-{version}-{Rid}.zip",
            BundleArtifact());

    private sealed class FixedClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Instant;
    }

    private sealed class ProxyBackend : ISystemProxyBackend
    {
        private ProxySettings? _settings;

        public IReadOnlyList<ProxyService> ListServices() => [new("office", "wifi")];
        public ProxySettings? ReadProxySettings(ProxyService service) => _settings;
        public void WriteProxySettings(ProxyService service, ProxySettings? settings) => _settings = settings;
        public void Lock() { }
        public void CommitAndApply() { }
        public void Unlock() { }
    }
}
