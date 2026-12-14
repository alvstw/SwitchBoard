using System.Net;
using System.Security.Cryptography;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Http;

namespace SwitchBoard.Daemon.Tests;

public sealed class OutboundHttpSecurityUnitTests
{
    private static readonly Uri Source = new("https://assets.example.test/catalog/data");
    private static readonly byte[] Payload = Enumerable.Range(0, 32771).Select(i => (byte)(i % 251)).ToArray();
    private static readonly string Pin = Convert.ToHexStringLower(SHA256.HashData(Payload));

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("0.255.255.255")]
    [InlineData("10.0.0.1")]
    [InlineData("100.64.0.1")]
    [InlineData("100.127.255.255")]
    [InlineData("127.0.0.1")]
    [InlineData("127.255.255.254")]
    [InlineData("169.254.169.254")]
    [InlineData("172.16.0.1")]
    [InlineData("172.31.255.254")]
    [InlineData("192.0.0.1")]
    [InlineData("192.0.2.1")]
    [InlineData("192.88.99.1")]
    [InlineData("192.168.1.1")]
    [InlineData("198.18.0.1")]
    [InlineData("198.19.255.255")]
    [InlineData("198.51.100.10")]
    [InlineData("203.0.113.1")]
    [InlineData("224.0.0.1")]
    [InlineData("239.255.255.255")]
    [InlineData("240.0.0.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("::1")]
    [InlineData("fc00::1")]
    [InlineData("fd12::1")]
    [InlineData("fe80::1")]
    [InlineData("ff02::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:169.254.169.254")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("2001::1")]
    [InlineData("2001:2::1")]
    [InlineData("2001:db8::1")]
    [InlineData("2002::1")]
    [InlineData("3fff:fff::1")]
    public void ProhibitedAddressesAreRefusedAsBothDnsAnswersAndLiterals(string address)
    {
        Assert.True(OutboundAddressPolicy.IsBlockedIpAddress(IPAddress.Parse(address)));
        Assert.False(OutboundAddressPolicy.IsAllowed(Literal(address)));
    }

    [Theory]
    [InlineData("1.1.1.1")]
    [InlineData("8.8.8.8")]
    [InlineData("100.63.255.255")]
    [InlineData("100.128.0.0")]
    [InlineData("172.15.255.255")]
    [InlineData("172.32.0.0")]
    [InlineData("198.51.101.10")]
    [InlineData("::ffff:8.8.8.8")]
    [InlineData("2606:4700:4700::1111")]
    public void PublicAddressesPassBothAdmissionChecks(string address)
    {
        Assert.False(OutboundAddressPolicy.IsBlockedIpAddress(IPAddress.Parse(address)));
        Assert.True(OutboundAddressPolicy.IsAllowed(Literal(address)));
    }

    private static Uri Literal(string address) =>
        new(address.Contains(':') ? $"https://[{address}]/" : $"https://{address}/");

    [Theory]
    [InlineData("http://example.com/")]
    [InlineData("https://example.com:0/")]
    [InlineData("https://u:p@example.com/")]
    [InlineData("https://user@example.com/")]
    [InlineData("https://localhost/")]
    [InlineData("https://foo.LocalHost./")]
    [InlineData("https://router.local/")]
    [InlineData("https://db.internal/")]
    [InlineData("https://service.home.arpa/")]
    [InlineData("https://example.com/a\tb")]
    [InlineData("https://example.com/a%0Db")]
    [InlineData("https://example.com/?q=%00")]
    [InlineData("https://example.com/%E2%80%AE")]
    [InlineData("https://example.com/%E2%80%A8")]
    [InlineData("/relative")]
    public void UnsafeSourcesAreRejectedBeforeTransport(string value) =>
        Assert.False(OutboundAddressPolicy.IsAllowed(new Uri(value, UriKind.RelativeOrAbsolute)));

    [Fact]
    public async Task DirectProbeRejectsAnAlternateHttpsPortBeforeSending()
    {
        var handler = new Handler(_ => Ok());
        using var probe = new HttpsDirectPathProbe(handler, [new Uri("https://example.com:8443/")]);
        Assert.Equal(ProbeOutcome.Inconclusive, (await probe.ProbeDirectPathAsync(TimeSpan.FromSeconds(1))).Value);
        Assert.Empty(handler.Requests);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExactLimitAcrossMultipleChunksReturnsOnlyThePinnedBytes(bool declared)
    {
        using var stream = new Body(Payload);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ => Streaming(stream, declared ? Payload.Length : null)));
        var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length);
        Assert.Equal(Payload, result.Value);
        Assert.Equal(Pin, Convert.ToHexStringLower(SHA256.HashData(result.Value)));
        Assert.Equal(Payload.Length, stream.BytesRead);
    }

    [Fact]
    public async Task ThreeRedirectsResolveAgainstEachPreviousHostAndTheFourthIsNeverFollowed()
    {
        var mirror = new Uri("https://mirror.example.test/new/index");
        var relative = new Uri("https://mirror.example.test/new/part");
        var cdn = new Uri("https://cdn.example.test/data");
        foreach (var fourth in new[] { false, true })
        {
            var handler = new Handler(uri => uri == Source ? Redirect(301, mirror.AbsoluteUri)
                : uri == mirror ? Redirect(307, "part")
                : uri == relative ? Redirect(308, "//cdn.example.test/data")
                : fourth ? Redirect(303, "/extra") : Ok());
            using var fetcher = new BoundedHttpsAssetFetcher(handler);
            var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length);
            Assert.Equal([Source, mirror, relative, cdn], handler.Requests);
            if (fourth) Assert.IsType<SecurityViolationError>(result.Error);
            else Assert.Equal(Payload, result.Value);
        }
    }

    [Theory]
    [InlineData("http://example.com/asset")]
    [InlineData("https://127.0.0.1/")]
    [InlineData("//[::ffff:169.254.169.254]/")]
    [InlineData("https://user@example.com/")]
    public async Task UnsafeSecondHopIsRejectedEvenAfterASafeRedirect(string target)
    {
        var handler = new Handler(uri => Redirect(302, uri == Source ? "/safe" : target));
        using var fetcher = new BoundedHttpsAssetFetcher(handler);
        var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length);
        Assert.IsType<SecurityViolationError>(result.Error);
        Assert.Equal([Source, new Uri(Source, "/safe")], handler.Requests);
    }

    [Theory]
    [InlineData("/discard\t/../data")]
    [InlineData("/discard%0A/../data")]
    [InlineData("/discard%E2%80%AD/../data")]
    public async Task RedirectControlsAreRejectedBeforePathNormalization(string location)
    {
        var handler = new Handler(_ => Redirect(302, location));
        using var fetcher = new BoundedHttpsAssetFetcher(handler);
        var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length);
        Assert.IsType<SwitchBoard.Kernel.ProtocolViolationError>(result.Error);
        Assert.Equal([Source], handler.Requests);
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 16386)]
    public async Task ExcessLengthIsRejectedAtHeadersOrAtTheFirstExtraByte(bool declared, int expectedRead)
    {
        using var stream = new Body(Payload);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ => Streaming(stream, declared ? Payload.Length : null)));
        var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, 16385);
        Assert.IsType<SecurityViolationError>(result.Error);
        Assert.Equal(expectedRead, stream.BytesRead);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public async Task EvenAPinnedBodyMustMatchItsDeclaredLength(int difference)
    {
        using var stream = new Body(Payload);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ => Streaming(stream, Payload.Length + difference)));
        var result = await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length + 1);
        Assert.IsType<SwitchBoard.Kernel.ProtocolViolationError>(result.Error);
    }

    [Theory]
    [InlineData(HttpStatusCode.NotModified)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task UnsuccessfulStatusNeverReleasesAPinnedBody(HttpStatusCode status)
    {
        using var stream = new Body(Payload);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ =>
            new HttpResponseMessage(status) { Content = new StreamContent(stream) }));
        Assert.IsType<UnavailableError>((await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length)).Error);
        Assert.Equal(0, stream.BytesRead);
    }

    [Fact]
    public async Task AChangeInTheFinalChunkInvalidatesTheEntireDownload()
    {
        var changed = Payload.ToArray();
        changed[^1] ^= 1;
        using var stream = new Body(changed);
        using var fetcher = new BoundedHttpsAssetFetcher(new Handler(_ => Streaming(stream, null)));
        Assert.IsType<SecurityViolationError>((await fetcher.FetchVerifiedAssetAsync(Source, Pin, Payload.Length)).Error);
        Assert.Equal(Payload.Length, stream.BytesRead);
    }

    [Fact]
    public async Task DnsOutboundHostValidatorRejectsPrivateLoopbackMixedAndUnresolvableAnswersAndAllowsPublic()
    {
        string[] privateIps = ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "::ffff:127.0.0.1"];
        foreach (var ip in privateIps)
        {
            var validator = new DnsOutboundHostValidator((_, _) => Task.FromResult(new[] { IPAddress.Parse(ip) }));
            Assert.IsType<SecurityViolationError>((await validator.ValidatePublicHostAsync(new Uri("https://probe.example.test/check"))).Error);
        }

        // Mixed public + private answers must fail closed.
        var mixed = new DnsOutboundHostValidator((_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("93.184.216.34"), IPAddress.Parse("10.0.0.1") }));
        Assert.IsType<SecurityViolationError>((await mixed.ValidatePublicHostAsync(new Uri("https://mixed.example.test/check"))).Error);

        // Empty or failing DNS resolution must fail closed.
        var empty = new DnsOutboundHostValidator((_, _) => Task.FromResult(Array.Empty<IPAddress>()));
        Assert.IsType<SecurityViolationError>((await empty.ValidatePublicHostAsync(new Uri("https://empty.example.test/check"))).Error);
        var failed = new DnsOutboundHostValidator((_, _) => throw new System.Net.Sockets.SocketException());
        Assert.IsType<SecurityViolationError>((await failed.ValidatePublicHostAsync(new Uri("https://fail.example.test/check"))).Error);

        // Public-only resolution succeeds.
        var valid = new DnsOutboundHostValidator((_, _) =>
            Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        Assert.True((await valid.ValidatePublicHostAsync(new Uri("https://public.example.test/check"))).IsSuccess);
    }

    private static HttpResponseMessage Ok() => new(HttpStatusCode.OK) { Content = new ByteArrayContent(Payload) };

    private static HttpResponseMessage Streaming(Stream body, long? length) =>
        new(HttpStatusCode.OK) { Content = new StreamContent(body) { Headers = { ContentLength = length } } };

    private static HttpResponseMessage Redirect(int status, string location)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status);
        Assert.True(response.Headers.TryAddWithoutValidation("Location", location));
        return response;
    }

    private sealed class Handler(Func<Uri, HttpResponseMessage> reply) : HttpMessageHandler
    {
        public List<Uri> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var uri = request.RequestUri!;
            Requests.Add(uri);
            return Task.FromResult(reply(uri));
        }
    }

    private sealed class Body(byte[] bytes) : MemoryStream(bytes, writable: false)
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
}
