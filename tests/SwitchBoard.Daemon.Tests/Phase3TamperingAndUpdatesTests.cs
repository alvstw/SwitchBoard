using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SwitchBoard.Composition.Updates;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Application.Tampering;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.Internal.Tampering;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.MacOS.Tampering;
using SwitchBoard.Machine.Persistence;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Persistence;
using SwitchBoard.Release;
using static System.Net.Http.HttpMethod;
using static System.Net.HttpStatusCode;
using static SwitchBoard.Platform.Contracts.Access.AccessPermission;

namespace SwitchBoard.Daemon.Tests;

public sealed class Phase3TamperingAndUpdatesTests
{
    private const string Import = "/v1/network/config/import";
    private const string Update = "/v1/platform/update";
    private const string FeedUrl = "https://updates.example.test";
    private const string Downloads = "https://github.com/example/switchboard/releases/download/";
    private static readonly TestClock Clock = new();
    private static readonly FixtureVersion Version = new();

    [Fact]
    public async Task LivePhase3ScansCompareAllEightSetsWithoutSavingThisMacAsABaseline()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var version = new RunningMacOsVersionProvider();
        var sources = MacTamperingSources.CreatePhase3Sources(version).Select(s => new ObservedSource(s)).ToArray();
        Assert.Equal([WatchedSet.LaunchItems, WatchedSet.SystemExtensions, WatchedSet.SystemProxy, WatchedSet.NameResolution],
            sources.Select(s => s.Set).Order());
        var location = new StorageLocation(app.StorePath);
        var repository = new SqliteMachineBaselineRepository(location);
        var host = new MachineTamperingHost(sources, version, repository, new TestAnchor(),
            new SqliteFsmTransitionStore(location, app.Clock), app.Runtime.Events, app.Clock);

        async Task<Inventory> ScanAsync()
        {
            var status = (await host.ScanNowAsync()).Value;
            Assert.Equal("NoBaseline", status.AnchorStatus);
            Assert.Equal(Enum.GetValues<WatchedSet>(), status.Sets.Select(s => s.Set).Order());
            var readings = new List<SetReading>();
            foreach (var comparison in status.Sets)
            {
                var source = sources.SingleOrDefault(s => s.Set == comparison.Set);
                if (source is null)
                {
                    Assert.Equal(SetState.NotRead, comparison.State);
                    Assert.Equal("NoSource", comparison.NotReadReason);
                    continue;
                }

                // The bounded scanner turns a thrown exception into Failed. Require a real source answer.
                var reading = source.TakeReading();
                Assert.Equal(comparison.Set, reading.Set);
                Assert.Equal(reading.Members.Count, comparison.ObservedMemberCount);
                Assert.InRange(comparison.ObservedMemberCount, 0, 4096);
                Assert.Equal(reading.NotReadBecause?.ToString(), comparison.NotReadReason);
                Assert.Equal(reading.IsRead ? SetState.NotApproved : SetState.NotRead, comparison.State);
                if (!reading.IsRead)
                {
                    Assert.True(reading.NotReadBecause is NotReadReason.NotThere or NotReadReason.Refused
                        or NotReadReason.NotUnderstood or NotReadReason.Failed);
                    Assert.Empty(reading.Members);
                }
                Assert.True(reading.Members.All(m => Fingerprint.IsDigest(m.Fingerprint.Value)));
                readings.Add(reading);
            }

            // Reconstruct the digest from the same sample. Live files may change between scans.
            var inventory = Inventory.From(app.Clock.GetUtcNow(), version.ReadCurrentVersion(), readings);
            Assert.True(Fingerprint.IsDigest(status.ObservedInventoryDigest));
            Assert.True(inventory.Digest.Value == status.ObservedInventoryDigest);
            return inventory;
        }

        var first = await ScanAsync();
        var second = await ScanAsync();
        var sameFacts = first.Readings.Zip(second.Readings).All(pair =>
            pair.First.IsRead == pair.Second.IsRead && pair.First.Members.SequenceEqual(pair.Second.Members));
        Assert.Equal(sameFacts, first.Digest == second.Digest);
        Assert.Empty((await repository.GetCurrentAsync()).Value.Sets);
    }

    [Fact]
    public async Task HostsAndResolversDetectDriftAgainstTheStoredFixtureBaseline()
    {
        await using var app = await DaemonSandbox.StartAsync();
        using var files = new TemporaryDirectory();
        var hosts = files.Write("hosts", "127.0.0.1 localhost\n");
        var resolver = files.Folder("resolver");
        var domain = files.Write("resolver/example.test", "nameserver 192.0.2.1\n");
        var source = new NameResolutionSource(Version, hosts, resolver);
        var reading = await ReadAsync(source);
        Assert.Equal(["hosts", "resolver/example.test"], reading.Members.Select(m => m.Identity.Value));
        var inventory = Inventory.From(reading.At, Version.ReadCurrentVersion(), [reading]);
        var baseline = MachineBaseline.Approve(inventory, inventory.Digest, "fixture", app.Clock).Value.Baseline;
        var location = new StorageLocation(app.StorePath);
        Assert.True((await new SqliteMachineBaselineRepository(location).SaveAsync(baseline)).IsSuccess);
        var host = new MachineTamperingHost([source], Version, new SqliteMachineBaselineRepository(location),
            new TestAnchor(baseline.ComputeAnchorDigest()), new SqliteFsmTransitionStore(location, app.Clock),
            app.Runtime.Events, app.Clock);

        var original = (await host.ScanNowAsync()).Value;
        // SHA-256 of eight big-endian set/count pairs, with the two length-prefixed names
        // and domain-separated (0x00 || regular bytes) SHA-256 fingerprints in set 5.
        Assert.Equal("7f32797fe81cd1895179d7cd1b42308187322bd6a66f06b8286b29238fbc3da3", original.ObservedInventoryDigest);
        Assert.Equal("Matched", original.AnchorStatus);
        Assert.Equal(SetState.AsApproved, original.Sets.Single(s => s.Set == source.Set).State);
        File.WriteAllText(domain, "nameserver 192.0.2.2\n");
        var changed = (await host.ScanNowAsync()).Value;
        Assert.NotEqual(original.ObservedInventoryDigest, changed.ObservedInventoryDigest);
        Assert.Equal("Drifted", changed.Phase);
        var change = Assert.Single(changed.Sets.Single(s => s.Set == source.Set).Changes);
        Assert.Equal(MemberChangeKind.Changed, change.Kind);
        Assert.Equal("resolver/example.test", change.Identity);
        Assert.Equal(Fingerprint.Of([0x00, .. "nameserver 192.0.2.1\n"u8]).Value, change.ApprovedFingerprint);
        Assert.Equal(Fingerprint.Of([0x00, .. "nameserver 192.0.2.2\n"u8]).Value, change.CurrentFingerprint);

        var link = File.CreateSymbolicLink(files.PathFor("linked-hosts"), hosts);
        AssertUnread(await ReadAsync(new NameResolutionSource(Version, link.FullName, resolver)));
    }

    [Fact]
    public async Task LaunchItemsScopeNamesSkipLinksAndRefuseOversizedFilesWithoutPartialResults()
    {
        using var files = new TemporaryDirectory();
        var daemons = files.Folder("daemons");
        var agents = files.Folder("agents");
        var user = files.Folder("user");
        var first = files.Write("daemons/job.plist", "fixture");
        files.Write("agents/job.plist", "agent");
        files.Write("user/job.plist", "user");
        files.Write("agents/unrelated.txt", "ignore");
        files.Folder("agents/nested");
        files.Write("agents/nested/hidden.plist", "ignore");
        File.CreateSymbolicLink(files.PathFor("agents/link.plist"), first);
        var source = new LaunchItemsSource(Version, daemons, agents, user);
        var reading = await ReadAsync(source);
        Assert.Equal(["system-agent/job.plist", "system-agent/link.plist", "system-daemon/job.plist", "user-agent/job.plist"],
            reading.Members.Select(m => m.Identity.Value));
        Assert.Equal(Fingerprint.Of([0x01, .. System.Text.Encoding.UTF8.GetBytes(first)]), reading.Members[1].Fingerprint);
        Assert.Equal(Fingerprint.Of([0x00, .. "fixture"u8]), reading.Members[2].Fingerprint);

        var link = Directory.CreateSymbolicLink(files.PathFor("linked"), agents);
        AssertUnread(await ReadAsync(new LaunchItemsSource(Version, daemons, link.FullName)));
        AssertUnread(await ReadAsync(new LaunchItemsSource(Version, daemons, "relative")));
        File.WriteAllBytes(first, new byte[256 * 1024]);
        Assert.True((await ReadAsync(source)).IsRead);
        File.AppendAllText(first, "x");
        AssertUnread(await ReadAsync(source));
    }

    [Theory]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData("/", null)]
    [InlineData("//", null)]
    [InlineData("/var", null)]
    [InlineData("/var/", null)]
    [InlineData("/private/var", null)]
    [InlineData("/var/empty", null)]
    [InlineData("/var/empty/", null)]
    [InlineData("/var/empty//", null)]
    [InlineData("/private/var/empty", null)]
    [InlineData("/private/var/empty/", null)]
    [InlineData("/var/folders/test", "/private/var/folders/test/Library/LaunchAgents")]
    [InlineData("/Users/alice", "/Users/alice/Library/LaunchAgents")]
    [InlineData("/Users/alice/", "/Users/alice/Library/LaunchAgents")]
    public void LaunchItemsResolvesServiceAccountAndVarHomesSafely(string? home, string? expected) =>
        Assert.Equal(expected, LaunchItemsSource.ResolveUserLaunchAgentsPath(home));

    [Fact]
    public async Task LaunchItemsSkipsServiceAccountEmptyHomeAndKeepsExplicitPathsStrict()
    {
        using var files = new TemporaryDirectory();
        var daemons = files.Folder("daemons");
        var agents = files.Folder("agents");
        files.Write("daemons/job.plist", "fixture");
        files.Write("agents/job.plist", "agent");

        var resolvedEmpty = LaunchItemsSource.ResolveUserLaunchAgentsPath("/var/empty");
        Assert.Null(resolvedEmpty);
        var synthetic = await ReadAsync(new LaunchItemsSource(Version, daemons, agents, resolvedEmpty));
        Assert.True(synthetic.IsRead);
        Assert.Null(synthetic.NotReadBecause);
        Assert.True(synthetic.Verified);
        Assert.Equal(["system-agent/job.plist", "system-daemon/job.plist"],
            synthetic.Members.Select(m => m.Identity.Value));

        // The 4-arg constructor keeps explicit paths unrewritten and strict under O_NOFOLLOW_ANY.
        AssertUnread(await ReadAsync(new LaunchItemsSource(Version, daemons, agents, "/var/empty/Library/LaunchAgents")));

        var liveVersion = new RunningMacOsVersionProvider();
        var running = liveVersion.ReadCurrentVersion();
        var live = await new LaunchItemsSource(liveVersion, "/Library/LaunchDaemons", "/Library/LaunchAgents", resolvedEmpty)
            .ReadAsync(Clock.GetUtcNow());
        if (live.IsRead)
        {
            Assert.Null(live.NotReadBecause);
            Assert.Equal(running?.Major == 27, live.Verified);
        }
        else
        {
            Assert.True(live.NotReadBecause is NotReadReason.Refused or NotReadReason.NotUnderstood or NotReadReason.NotThere or NotReadReason.Failed);
            Assert.False(live.Verified);
        }
    }

    [Fact]
    public async Task SystemExtensionsRejectDuplicateIdentitiesAndTheFirstMemberOverTheLimit()
    {
        using var files = new TemporaryDirectory();
        var source = new SystemExtensionsSource(Version, files.PathFor("db.plist"));
        static string Entry(int id) =>
            $"<dict><key>identifier</key><string>test.ext.{id}</string><key>teamID</key><string>TEAM</string></dict>";
        void Write(string entries) => files.Write("db.plist",
            $"<plist version=\"1.0\"><dict><key>extensions</key><array>{entries}</array></dict></plist>");

        Write(Entry(1) + Entry(1));
        AssertUnread(await ReadAsync(source));
        var full = string.Concat(Enumerable.Range(0, 4096).Select(Entry));
        Write(full);
        var reading = await ReadAsync(source);
        Assert.Equal(4096, reading.Members.Count);
        Assert.Equal("TEAM:test.ext.0", reading.Members[0].Identity.Value);
        Write(full + Entry(4096));
        AssertUnread(await ReadAsync(source));
    }

    [Fact]
    public async Task ProxyFingerprintsIgnoreUnwatchedFieldsAndDictionaryOrderButIncludeThePort()
    {
        using var files = new TemporaryDirectory();
        const string id = "00000000-0000-4000-8000-000000000001";
        var source = new SystemProxySource(Version, files.PathFor("preferences.plist"));
        async Task<Fingerprint> ReadProxyAsync(string fields)
        {
            files.Write("preferences.plist", $"""
                <plist version="1.0"><dict><key>NetworkServices</key><dict>
                <key>{id}</key><dict><key>Proxies</key><dict>{fields}</dict></dict>
                </dict></dict></plist>
                """);
            var member = Assert.Single((await ReadAsync(source)).Members);
            Assert.Equal($"service/{id}", member.Identity.Value);
            return member.Fingerprint;
        }

        const string enabled = "<key>HTTPEnable</key><integer>1</integer>";
        const string port = "<key>HTTPPort</key><integer>8080</integer>";
        var original = await ReadProxyAsync(enabled + port);
        Assert.Equal(original, await ReadProxyAsync(port + enabled + "<key>Other</key><true/>"));
        Assert.NotEqual(original, await ReadProxyAsync(enabled + "<key>HTTPPort</key><integer>8081</integer>"));
    }

    private static async Task<SetReading> ReadAsync(IWatchedSetSource source)
    {
        var inventory = await new WatchedSetScanner([source], Version, Clock)
            .ScanAsync(Clock.GetUtcNow(), MachineTamperingFsm.PerSourceDeadline, CancellationToken.None);
        return inventory.Of(source.Set);
    }

    private static void AssertUnread(SetReading reading)
    {
        Assert.Equal(NotReadReason.NotUnderstood, reading.NotReadBecause);
        Assert.Empty(reading.Members);
    }

    private sealed class FixtureVersion : IRunningMacOsVersionProvider
    {
        public MacOSVersion ReadCurrentVersion() => MacOSVersion.Create("27.2.1").Value;
    }

    private sealed class ObservedSource(IWatchedSetSource source) : IWatchedSetSource
    {
        private SetReading? _reading;
        public string Name => source.Name;
        public string Source => source.Source;
        public WatchedSet Set => source.Set;
        public VerifiedVersions VerifiedOn => source.VerifiedOn;
        public async ValueTask<SetReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken) =>
            _reading = await source.ReadAsync(atUtc, cancellationToken);

        public SetReading TakeReading() => Assert.IsType<SetReading>(Interlocked.Exchange(ref _reading, null));
    }

    private sealed class TestAnchor(Fingerprint? digest = null) : IBaselineAnchorGateway
    {
        public ValueTask<Result<Fingerprint?>> ReadPinnedDigestAsync(CancellationToken cancellationToken) =>
            ValueTask.FromResult(Result.Success(digest));
        public ValueTask<RootAnchorStatus> VerifyAsync(MachineBaseline baseline, CancellationToken cancellationToken) =>
            ValueTask.FromResult(digest is null ? RootAnchorStatus.Missing :
                digest == baseline.ComputeAnchorDigest() ? RootAnchorStatus.Matches : RootAnchorStatus.Mismatch);
        public ValueTask<UnitResult> PinAsync(Fingerprint anchorDigest, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("Scans cannot pin a baseline.");
    }

    [Theory]
    [InlineData("1.1.0", true)]
    [InlineData("1.0.0", false)]
    [InlineData("0.9.0", false)]
    public async Task SignatureVerificationIsIndependentOfUpgradeEligibility(string version, bool eligible)
    {
        using var feed = new Feed();
        feed.Publish(version);
        var client = feed.Client;
        Assert.Null((await client.GetStatusAsync()).Value.LastCheckedAtUtc);
        Assert.Empty(feed.Http.Requests);
        var status = (await client.CheckNowAsync()).Value;
        Assert.True(status.SignatureVerified);
        Assert.Equal(eligible, status.UpdateEligible);
        Assert.Equal("1.0.0", status.CurrentVersion);
        Assert.Equal(version, status.AvailableVersion);
        Assert.Equal("Stable", status.AvailableChannel);
        Assert.Equal("Release notes", status.ReleaseNotesSummary);
        Assert.Equal(10, status.ManifestSequence);
        Assert.Equal(Clock.GetUtcNow().AddDays(1), status.ExpiresAtUtc);
        Assert.Equal(Clock.GetUtcNow(), status.LastCheckedAtUtc);
        Assert.Null(status.LastError);
        Assert.Equal(status, (await client.GetStatusAsync()).Value);
        Assert.Equal([FeedUrl + "/channels/stable.json", FeedUrl + "/channels/stable.sig"], feed.Http.Requests);
    }

    [Fact]
    public async Task ChangingValidJsonAfterSigningInvalidatesTheManifest()
    {
        using var feed = new Feed();
        feed.Publish();
        var json = Encoding.UTF8.GetString(feed.Http.Manifest);
        feed.Http.Manifest = Encoding.UTF8.GetBytes(json.Replace("Release notes", "Different notes", StringComparison.Ordinal));
        Assert.True(ChannelManifest.ParseAndValidate(feed.Http.Manifest).IsSuccess);
        await AssertRefusedAsync(feed);
    }

    [Fact]
    public async Task AChangedSignatureByteInAValidEnvelopeIsRefused()
    {
        using var feed = new Feed();
        feed.Publish();
        feed.Http.Signature[0] ^= 1;
        await AssertRefusedAsync(feed);
    }

    [Fact]
    public async Task ACorrectlySignedExpiredManifestIsRefused()
    {
        using var feed = new Feed();
        feed.Publish(expires: Clock.GetUtcNow().AddMinutes(-1));
        await AssertRefusedAsync(feed);
    }

    [Fact]
    public async Task AValidSignatureCannotMoveTheObservedSequenceBackOrLeaveAStaleOffer()
    {
        using var feed = new Feed();
        feed.Publish(sequence: 12);
        Assert.True((await feed.Client.CheckNowAsync()).Value.UpdateEligible);
        feed.Publish(sequence: 11);
        await AssertRefusedAsync(feed);
    }

    [Fact]
    public async Task TheFirstCheckEnforcesTheInstalledSequenceFloor()
    {
        using var feed = new Feed();
        feed.Publish(sequence: 8);
        await AssertRefusedAsync(feed);
        feed.Publish(sequence: 9);
        Assert.True((await feed.Client.CheckNowAsync()).Value.SignatureVerified);
    }

    [Fact]
    public async Task AValidSignatureCannotAuthorizeADifferentDownloadRepository()
    {
        using var feed = new Feed();
        feed.Publish(prefix: "https://github.com/other/switchboard/releases/download/");
        await AssertRefusedAsync(feed);
    }

    [Theory]
    [InlineData("http://updates.example.test")]
    [InlineData("https://127.0.0.1/feed")]
    [InlineData("https://192.168.0.1/feed")]
    [InlineData("https://updates.example.test/feed?query=1")]
    public async Task InvalidFeedPolicyFailsBeforeAnyRequest(string url)
    {
        using var feed = new Feed();
        feed.WritePolicy(UpdateMode.NotifyOnly, url);
        var result = await feed.Client.CheckNowAsync();
        Assert.IsType<ValidationFailedError>(result.Error);
        Assert.Empty(feed.Http.Requests);
    }

    [Fact]
    public async Task APrivateDnsSuffixIsBlockedEvenWhenPolicyAcceptsTheUrl()
    {
        using var feed = new Feed();
        feed.WritePolicy(UpdateMode.NotifyOnly, "https://updates.internal");
        await AssertRefusedAsync(feed);
        Assert.Empty(feed.Http.Requests);
    }

    [Theory]
    [InlineData("https://127.0.0.1/stable.json")]
    [InlineData("https://10.0.0.1/stable.json")]
    [InlineData("https://[::1]/stable.json")]
    public async Task OutboundPolicyBlocksPrivateRedirectsBeforeTheSecondRequest(string target)
    {
        using var feed = new Feed();
        feed.Http.Redirect = new Uri(target);
        await AssertRefusedAsync(feed);
        Assert.Equal(FeedUrl + "/channels/stable.json", Assert.Single(feed.Http.Requests));
    }

    [Fact]
    public async Task DisabledPolicyNeverContactsTheConfiguredFeed()
    {
        using var feed = new Feed();
        feed.WritePolicy(UpdateMode.Disabled, FeedUrl);
        var initial = (await feed.Client.GetStatusAsync()).Value;
        Assert.Equal("Disabled", initial.Mode);
        Assert.Equal(FeedUrl, initial.FeedBaseUrl);
        var check = (await feed.Client.CheckNowAsync()).Value;
        Assert.Equal("Disabled", check.Mode);
        Assert.False(check.SignatureVerified);
        Assert.False(check.UpdateEligible);
        Assert.Empty(feed.Http.Requests);
    }

    private static async Task AssertRefusedAsync(Feed feed)
    {
        var result = await feed.Client.CheckNowAsync();
        Assert.IsType<SecurityViolationError>(result.Error);
        var status = (await feed.Client.GetStatusAsync()).Value;
        Assert.False(status.SignatureVerified);
        Assert.False(status.UpdateEligible);
        Assert.Null(status.AvailableVersion);
        Assert.Null(status.ReleaseNotesSummary);
        Assert.Null(status.ManifestSequence);
        Assert.Equal(result.Error.Message, status.LastError);
    }

    private sealed class Feed : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        private readonly TemporaryDirectory _state = new();
        public FeedHandler Http { get; } = new();
        public SignedReleaseFeedClient Client { get; }

        public Feed()
        {
            try
            {
                WritePolicy(UpdateMode.NotifyOnly, FeedUrl);
                _state.Write("release-state.json",
                    """{"schemaVersion":1,"current":{"version":"1.0.0"},"lastManifestSequence":9}""");
                var key = ReleaseSigningPublicKey.Create("fixture", _key.ExportSubjectPublicKeyInfo()).Value;
                Client = SignedReleaseFeedClient.CreateForTesting(_state.Root, Clock,
                    ReleaseTrustRing.Create(key).Value, Http, Downloads);
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        public void WritePolicy(UpdateMode mode, string url) =>
            _state.Write("update-policy.json", PolicyJson(mode, url));

        public void Publish(string version = "1.1.0", long sequence = 10, DateTimeOffset? expires = null,
            string prefix = Downloads)
        {
            var now = Clock.GetUtcNow();
            var sha = new string('a', 64);
            var zip = $"switchboard-{version}-osx-arm64.zip";
            var bundle = new BundleArtifactRecord("osx-arm64", sha, sha, sha, sha, "1.2.3", sha, sha, 512);
            var artifact = new ChannelArtifactRecord(zip, 1234, sha, $"{prefix}v{version}/{zip}", bundle);
            var document = new ChannelManifestDocument(2, version, ReleaseChannel.Stable, "0.9.0",
                now.AddDays(-1), sequence, expires ?? now.AddDays(1), [artifact], "Release notes");
            Http.Manifest = JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ChannelManifestDocument);
            Http.Signature = _key.SignData(Http.Manifest, HashAlgorithmName.SHA384,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public void Dispose()
        {
            Client?.Dispose();
            _key.Dispose();
            _state.Dispose();
        }
    }

    private sealed class FeedHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];
        public byte[] Manifest { get; set; } = [];
        public byte[] Signature { get; set; } = [];
        public Uri? Redirect { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(Get, request.Method);
            var url = request.RequestUri!.AbsoluteUri;
            Requests.Add(url);
            if (Redirect is not null)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = Redirect } });

            var bytes = url switch
            {
                FeedUrl + "/channels/stable.json" => Manifest,
                FeedUrl + "/channels/stable.sig" => JsonSerializer.SerializeToUtf8Bytes(
                    new ReleaseSignatureDocument(1, "ECDSA-P384-SHA384", "fixture", Convert.ToBase64String(Signature)),
                    ReleaseJsonContext.Default.ReleaseSignatureDocument),
                _ => throw new InvalidOperationException("Unexpected release feed request."),
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) });
        }
    }

    private static string PolicyJson(UpdateMode mode, string url) =>
        JsonSerializer.Serialize(new UpdatePolicyDocument(1, ReleaseChannel.Stable, mode, Clock.GetUtcNow(), url),
            ReleaseJsonContext.Default.UpdatePolicyDocument);

    private const string Password = "synthetic-exit-password";
    private const string Uuid = "1f544486-dc1c-4297-b576-249adbe6377a";
    private const string ControllerSecret = "synthetic-controller-secret";
    private const string Legacy = $"""
        external-controller: 127.0.0.1:9090
        secret: {ControllerSecret}
        proxies:
          - name: First
            type: trojan
            server: first.example.test
            port: 443
            password: {Password}
          - name: Second
            type: vmess
            server: second.example.test
            port: 443
            uuid: {Uuid}
        rules:
          - DOMAIN,example.test,First
          - MATCH,Second
        """;

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    public async Task OnlyAdministerCanImportOrCheckForUpdates(AccessPermission permission)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var caller = await app.IssueAsync(permission);
        await app.JsonAsync(Post, Import, caller, new { rawEngineConfigPayload = Legacy }, HttpStatusCode.Forbidden);
        await app.JsonAsync(Post, Update + "/check", caller, expected: HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task AdministratorImportPreviewReportsCredentialsWithoutReturningThemOrTheirReferences()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var preview = await app.JsonAsync(Post, Import, admin, new { rawEngineConfigPayload = Legacy });
        Assert.True(preview.GetProperty("valid").GetBoolean());
        Assert.Equal(2, preview.GetProperty("extractedSecretCount").GetInt32());
        var stripped = preview.GetProperty("strippedManagedKeys").EnumerateArray().Select(k => k.GetString()).ToArray();
        Assert.Contains("external-controller", stripped);
        Assert.Contains("secret", stripped);
        var snapshot = preview.GetProperty("canonicalSnapshotJson").GetString();
        Assert.NotNull(snapshot);
        var exits = JsonElement.Parse(snapshot).GetProperty("exits");
        Assert.Equal(2, exits.GetArrayLength());
        Assert.All(exits.EnumerateArray(), exit => Assert.True(exit.GetProperty("hasSecret").GetBoolean()));
        foreach (var hidden in new[] { "secretId", Password, Uuid, ControllerSecret })
        {
            Assert.False(snapshot.Contains(hidden, StringComparison.Ordinal));
            Assert.False(preview.GetRawText().Contains(hidden, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task AdministratorValidateAcceptsPublicHasSecretSnapshotWithSecretChanges()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var preview = await app.JsonAsync(Post, Import, admin, new { rawEngineConfigPayload = Legacy });
        var snapshot = preview.GetProperty("canonicalSnapshotJson").GetString()!;
        var exits = JsonElement.Parse(snapshot).GetProperty("exits").EnumerateArray().ToArray();
        var changes = exits.Select(exit => new
        {
            ownerKind = "Exit",
            ownerId = exit.GetProperty("id").GetString()!,
            action = "Replace",
            payloadJson = exit.GetProperty("name").GetString() == "First"
                ? "{\"schemaVersion\":1,\"password\":\"validated-password\"}"
                : "{\"schemaVersion\":1,\"uuid\":\"01960000-0000-7000-8000-000000000002\"}",
        }).ToArray();

        var validated = await app.JsonAsync(Post, "/v1/network/config/validate", admin, new
        {
            canonicalSnapshotJson = snapshot,
            secretChanges = changes,
        });
        Assert.True(validated.GetProperty("valid").GetBoolean());
        Assert.Empty(validated.GetProperty("errors").EnumerateArray());

        var missingCredentials = await app.JsonAsync(Post, "/v1/network/config/validate", admin, new
        {
            canonicalSnapshotJson = snapshot,
        });
        Assert.False(missingCredentials.GetProperty("valid").GetBoolean());
        Assert.NotEmpty(missingCredentials.GetProperty("errors").EnumerateArray());

        var traced = await app.JsonAsync(Post, "/v1/network/routing/trace", admin, new
        {
            input = "example.com",
            draftCanonicalSnapshotJson = snapshot,
        });
        Assert.Equal("Matched", traced.GetProperty("outcome").GetString());

        // SECURITY INVARIANT: INV-SECRETS-ISOLATED
        // HTTPS validate and apply reject raw secretId (even without hasSecret) and reject newSecretPayloads.
        var rawSecretIdSnapshot = snapshot.Replace("\"hasSecret\":true", "\"secretId\":\"01960000-0000-7000-8000-000000000099\"", StringComparison.Ordinal);
        await app.JsonAsync(Post, "/v1/network/config/validate", admin, new
        {
            canonicalSnapshotJson = rawSecretIdSnapshot,
        }, BadRequest);
        await app.JsonAsync(Put, "/v1/network/config", admin, new
        {
            clientRequestKey = "raw-secret-id",
            expectedActiveRevision = 0,
            summary = "Raw secretId refused",
            canonicalSnapshotJson = rawSecretIdSnapshot,
        }, BadRequest);
        await app.JsonAsync(Post, "/v1/network/config/validate", admin, new
        {
            canonicalSnapshotJson = snapshot,
            newSecretPayloads = new Dictionary<string, string> { ["01960000-0000-7000-8000-000000000099"] = "pw" },
        }, BadRequest);
        await app.JsonAsync(Put, "/v1/network/config", admin, new
        {
            clientRequestKey = "raw-payloads",
            expectedActiveRevision = 0,
            summary = "Raw payloads refused",
            canonicalSnapshotJson = snapshot,
            newSecretPayloads = new Dictionary<string, string> { ["01960000-0000-7000-8000-000000000099"] = "pw" },
        }, BadRequest);
    }

    [Fact]
    public async Task AdministratorImportReturnsValidationErrorsForAForbiddenListener()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var preview = await app.JsonAsync(Post, Import, admin, new { rawEngineConfigPayload = "tproxy-port: 7893\n" + Legacy });
        Assert.False(preview.GetProperty("valid").GetBoolean());
        Assert.Equal(JsonValueKind.Null, preview.GetProperty("canonicalSnapshotJson").ValueKind);
        Assert.Contains(preview.GetProperty("errors").EnumerateArray(),
            error => error.GetString()!.Contains("tproxy-port", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(Observe)]
    [InlineData(Operate)]
    [InlineData(Administer)]
    public async Task EveryPermissionCanReadUpdateStatusWithAStreamWatermark(AccessPermission permission)
    {
        await using var app = await DaemonSandbox.StartAsync();
        var caller = await app.IssueAsync(permission);
        var status = await app.JsonAsync(Get, Update + "/status", caller);
        AssertStatus(app, status, "DownloadAndNotify");
        Assert.Equal(JsonValueKind.Null, status.GetProperty("feedBaseUrl").ValueKind);
        Assert.Equal(JsonValueKind.Null, status.GetProperty("lastCheckedAtUtc").ValueKind);
        Assert.Equal(JsonValueKind.Null, status.GetProperty("lastError").ValueKind);
    }

    [Fact]
    public async Task AdministratorCanCheckDisabledPolicyButApplyHasNoRoute()
    {
        await using var app = await DaemonSandbox.StartAsync();
        var admin = await app.IssueAsync(Administer);
        var state = Directory.CreateDirectory(Path.Combine(Directory.GetParent(app.StorePath)!.Parent!.FullName, "state"));
        File.WriteAllText(Path.Combine(state.FullName, "update-policy.json"), PolicyJson(UpdateMode.Disabled, FeedUrl));
        var check = await app.JsonAsync(Post, Update + "/check", admin);
        AssertStatus(app, check, "Disabled");
        Assert.Equal(FeedUrl, check.GetProperty("feedBaseUrl").GetString());
        Assert.Equal(app.Clock.GetUtcNow(), check.GetProperty("lastCheckedAtUtc").GetDateTimeOffset());
        Assert.False(string.IsNullOrWhiteSpace(check.GetProperty("lastError").GetString()));
        await app.JsonAsync(Post, Update + "/apply", admin, expected: HttpStatusCode.NotFound);
    }

    private static void AssertStatus(DaemonSandbox app, JsonElement status, string mode)
    {
        var watermark = status.GetProperty("streamWatermark");
        var current = app.Runtime.Events.CurrentWatermark;
        Assert.Equal(current.Epoch, watermark.GetProperty("epoch").GetString());
        Assert.InRange(watermark.GetProperty("sequence").GetInt64(), 1, current.Sequence);
        Assert.Equal("Stable", status.GetProperty("channel").GetString());
        Assert.Equal(mode, status.GetProperty("mode").GetString());
        Assert.False(status.GetProperty("signatureVerified").GetBoolean());
        Assert.False(status.GetProperty("updateEligible").GetBoolean());
        foreach (var field in new[] { "currentVersion", "availableVersion", "availableChannel",
            "releaseNotesSummary", "manifestSequence", "expiresAtUtc" })
            Assert.Equal(JsonValueKind.Null, status.GetProperty(field).ValueKind);
    }

    private sealed class TemporaryDirectory : IDisposable
    {
        // The native file reader rejects links in any path component, including /tmp.
        public string Root { get; } = Directory.CreateDirectory($"/private/tmp/sb-phase3-{Guid.NewGuid():N}").FullName;
        public string PathFor(string name) => Path.Combine(Root, name);
        public string Folder(string name) => Directory.CreateDirectory(PathFor(name)).FullName;
        public string Write(string name, string value)
        {
            var path = PathFor(name);
            File.WriteAllText(path, value);
            return path;
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
