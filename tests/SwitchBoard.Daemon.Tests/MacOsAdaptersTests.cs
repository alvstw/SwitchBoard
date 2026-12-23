using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS;
using SwitchBoard.Machine.MacOS.Tampering;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Http;
using SwitchBoard.Network.MacOS;

namespace SwitchBoard.Daemon.Tests;

public sealed class MacOsAdaptersTests
{
    private static readonly Uri Asset = new("https://assets.example.test/data");
    private static readonly byte[] Bytes = "fixture"u8.ToArray();
    private static readonly string Pin = Convert.ToHexStringLower(SHA256.HashData(Bytes));

    [Fact]
    public async Task LiveSourcesReturnAllProtectionsAndNeverTrustUnverifiedVersions()
    {
        var version = new RunningMacOsVersionProvider();
        var running = version.ReadCurrentVersion();
        Assert.NotNull(running);
        var sources = MacPostureSources.CreateDefaultSources(version);
        Assert.Equal(18, sources.Count);
        var posture = await new BoundedPostureScanner(sources, new TestClock()).ScanAsync();
        Assert.Equal(18, posture.Readings.Count);
        foreach (var source in sources)
        {
            Assert.Equal(VerifiedVersions.Of("27", "27"), source.VerifiedOn);
            var reading = posture.Of(source.Protection);
            Assert.NotEqual(NotReadReason.NoSource, reading.NotReadBecause);
            if (!source.VerifiedOn.Covers(running))
            {
                Assert.False(reading.Verified);
                Assert.NotEqual(ReadingStanding.Protected, reading.Standing);
            }
            else if (reading.State != ReadingState.NotRead)
            {
                Assert.True(reading.Verified);
                Assert.NotEqual(ReadingStanding.Unverified, reading.Standing);
            }
        }

        // INV-POSTURE-CONSERVATIVE: macOS 27.x.y is covered while <=26, 28+, and null fail closed.
        var major27 = VerifiedVersions.Of("27", "27");
        Assert.False(major27.Covers(MacOSVersion.Create("26.9.9").Value));
        Assert.True(major27.Covers(MacOSVersion.Create("27").Value));
        Assert.True(major27.Covers(MacOSVersion.Create("27.0").Value));
        Assert.True(major27.Covers(MacOSVersion.Create("27.0.1").Value));
        Assert.True(major27.Covers(MacOSVersion.Create("27.3.1").Value));
        Assert.True(major27.Covers(MacOSVersion.Create("27.99.99").Value));
        Assert.False(major27.Covers(MacOSVersion.Create("28").Value));
        Assert.False(major27.Covers(MacOSVersion.Create("28.0").Value));
        Assert.False(major27.Covers(null));

        // Deterministic macOS 27.3.1 verification so macos-26 CI exercises the verified branch too.
        var macOs2731 = new FixedMacOsVersionProvider(MacOSVersion.Create("27.3.1").Value);
        var posture27Sources = MacPostureSources.CreateDefaultSources(macOs2731);
        var posture27 = await new BoundedPostureScanner(posture27Sources, new TestClock()).ScanAsync();
        foreach (var source in posture27Sources)
        {
            var reading = posture27.Of(source.Protection);
            if (reading.State != ReadingState.NotRead)
            {
                Assert.True(reading.Verified);
                Assert.NotEqual(ReadingStanding.Unverified, reading.Standing);
            }
        }

        // INV-POSTURE-CONSERVATIVE: macOS 28 remains unverified across every default Posture and Tampering source.
        var macOs28 = new FixedMacOsVersionProvider(MacOSVersion.Create("28.0").Value);
        var posture28Sources = MacPostureSources.CreateDefaultSources(macOs28);
        var posture28 = await new BoundedPostureScanner(posture28Sources, new TestClock()).ScanAsync();
        foreach (var source in posture28Sources)
        {
            var reading = posture28.Of(source.Protection);
            Assert.False(reading.Verified);
            Assert.NotEqual(ReadingStanding.Protected, reading.Standing);
        }

        var tampering28Sources = MacTamperingSources.CreateAllSources(macOs28);
        Assert.Equal(8, tampering28Sources.Count);
        foreach (var source in tampering28Sources)
        {
            Assert.Equal(VerifiedVersions.Of("27", "27"), source.VerifiedOn);
            var reading = await source.ReadAsync(new TestClock().GetUtcNow());
            Assert.False(reading.Verified);
        }
    }

    private sealed class FixedMacOsVersionProvider(MacOSVersion version) : IRunningMacOsVersionProvider
    {
        public MacOSVersion ReadCurrentVersion() => version;
    }

    [Fact]
    public async Task DeadlineDoesNotReleaseTheSlotOfAStalledSource()
    {
        var stalled = new StalledSource();
        var scanner = new BoundedPostureScanner([stalled], new TestClock(), TimeSpan.FromMilliseconds(60));
        var limit = TimeSpan.FromSeconds(3);
        try
        {
            var first = scanner.ScanAsync();
            await stalled.Entered.Task.WaitAsync(limit);
            foreach (var scan in new[] { first, scanner.ScanAsync(), scanner.ScanAsync() })
            {
                var reading = (await scan.WaitAsync(limit)).Of(stalled.Protection);
                Assert.Equal(ReadingState.NotRead, reading.State);
                Assert.Equal(NotReadReason.NoAnswerInTime, reading.NotReadBecause);
            }
            Assert.Equal(NotReadReason.NoAnswerInTime,
                (await scanner.ScanAsync().WaitAsync(limit)).Of(stalled.Protection).NotReadBecause);
            Assert.Equal(1, stalled.Reads);
        }
        finally
        {
            stalled.Release.TrySetResult();
            await stalled.Finished.Task.WaitAsync(limit);
        }
    }

    [Fact]
    public async Task LiveRouteSurveyParsesIpPrefixesWithinBudgetAndObservesPrimaryInterface()
    {
        var clock = new TestClock();
        var reader = new MacRouteTableReader(clock);
        var start = Stopwatch.GetTimestamp();
        var result = await reader.ObserveStructuredRoutesAsync();
        var elapsed = Stopwatch.GetElapsedTime(start);
        Assert.True(elapsed < TimeSpan.FromMilliseconds(200), $"Route survey took {elapsed.TotalMilliseconds:F1} ms");
        Assert.True(result.IsSuccess);
        Assert.NotEmpty(result.Value.Routes);
        foreach (var route in result.Value.Routes)
        {
            var parts = route.Destination.Split('/');
            Assert.True(parts.Length == 2 && IPAddress.TryParse(parts[0], out var ip)
                && ip.GetAddressBytes().Length == (route.IsIpv6 ? 16 : 4)
                && int.TryParse(parts[1], out var prefix) && prefix >= 0 && prefix <= (route.IsIpv6 ? 128 : 32));
            Assert.False(string.IsNullOrWhiteSpace(route.InterfaceName));
        }
        var primary = await new MacPrimaryInterfaceObserver(clock).ObservePrimaryInterfaceAsync();
        Assert.True(primary.IsSuccess);
        Assert.Equal(clock.GetUtcNow(), primary.Value.ObservedAtUtc);
        Assert.True(primary.Value.ActiveDnsServers.All(value => IPAddress.TryParse(value, out _)));
    }

    [Theory]
    [InlineData("http://assets.example.test")]
    [InlineData("https://localhost")]
    [InlineData("https://foo.localhost")]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://[::1]")]
    [InlineData("https://[::ffff:127.0.0.1]")]
    [InlineData("https://10.1.2.3")]
    [InlineData("https://172.16.1.2")]
    [InlineData("https://192.168.1.1")]
    [InlineData("https://169.254.1.2")]
    [InlineData("https://100.64.1.2")]
    [InlineData("https://198.18.1.2")]
    [InlineData("https://[fe80::1]")]
    public void OutboundPolicyRejectsUnsafeAddresses(string address) =>
        Assert.False(OutboundAddressPolicy.IsAllowed(new(address)));

    [Fact]
    public async Task OnlyPinnedBytesWithinTheLimitAreReturned()
    {
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ => Content()));
        Assert.Equal(Bytes, (await fetcher.FetchVerifiedAssetAsync(Asset, Pin, Bytes.Length)).Value);
        Assert.Equal(ErrorCode.SecurityViolation,
            (await fetcher.FetchVerifiedAssetAsync(Asset, new string('0', 64), Bytes.Length)).Error.Code);
        Assert.Equal(ErrorCode.SecurityViolation,
            (await fetcher.FetchVerifiedAssetAsync(Asset, Pin, Bytes.Length - 1)).Error.Code);
    }

    [Fact]
    public async Task UndeclaredLengthStopsAtTheFirstByteBeyondTheLimit()
    {
        using var body = new UnseekableBody(Bytes);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) }));
        var result = await fetcher.FetchVerifiedAssetAsync(Asset, Pin, maxBytes: 3);
        Assert.Equal(ErrorCode.SecurityViolation, result.Error.Code);
        Assert.Equal(4, body.BytesRead);
    }

    [Theory]
    [InlineData(3, true)]
    [InlineData(4, false)]
    public async Task RedirectsStopAtThree(int redirects, bool allowed)
    {
        var calls = 0;
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ =>
            ++calls <= redirects ? Redirect(new Uri(Asset, $"/{calls}")) : Content()));
        var result = await fetcher.FetchVerifiedAssetAsync(Asset, Pin, Bytes.Length);
        if (allowed) Assert.Equal(Bytes, result.Value);
        else Assert.Equal(ErrorCode.SecurityViolation, result.Error.Code);
        Assert.Equal(4, calls);
    }

    [Theory]
    [InlineData("http://assets.example.test/data")]
    [InlineData("https://127.0.0.1/data")]
    public async Task RedirectTargetIsCheckedBeforeSending(string target)
    {
        var calls = 0;
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ =>
            ++calls == 1 ? Redirect(new(target)) : Content()));
        Assert.Equal(ErrorCode.SecurityViolation,
            (await fetcher.FetchVerifiedAssetAsync(Asset, Pin, Bytes.Length)).Error.Code);
        Assert.Equal(1, calls);
    }

    [Theory]
    [InlineData(HttpStatusCode.NoContent, ProbeOutcome.Up)]
    [InlineData(HttpStatusCode.ServiceUnavailable, ProbeOutcome.Down)]
    public async Task DirectProbeUsesHead(HttpStatusCode status, ProbeOutcome expected)
    {
        HttpMethod? method = null;
        using var probe = new HttpsDirectPathProbe(new Handler(request =>
        {
            method = request.Method;
            return new(status);
        }), [Asset]);
        Assert.Equal(expected, (await probe.ProbeDirectPathAsync(TimeSpan.FromSeconds(1))).Value);
        Assert.Equal(HttpMethod.Head, method);
    }

    private static HttpResponseMessage Content() => new(HttpStatusCode.OK) { Content = new ByteArrayContent(Bytes) };
    private static HttpResponseMessage Redirect(Uri target) => new(HttpStatusCode.Redirect) { Headers = { Location = target } };

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> reply) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(reply(request));
    }

    private sealed class UnseekableBody(byte[] bytes) : MemoryStream(bytes, writable: false)
    {
        public override bool CanSeek => false;
        public int BytesRead { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var count = await base.ReadAsync(buffer, cancellationToken);
            BytesRead += count;
            return count;
        }
    }

    private sealed class StalledSource : IProtectionSource
    {
        public string Name => "stalled";
        public string Source => Name;
        public Protection Protection => Protection.Administrators;
        public VerifiedVersions VerifiedOn => VerifiedVersions.Of("26", "26");
        public int Reads;
        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async ValueTask<PostureReading> ReadAsync(DateTimeOffset atUtc, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Reads);
            Entered.TrySetResult();
            await Release.Task;
            Finished.TrySetResult();
            return PostureReading.OfMembers(Protection, [], Source, atUtc, "done");
        }
    }
}
