using System.Net;
using System.Text.Json;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// <c>GET /v1/machine/posture</c> on the real daemon, with a made-up Mac behind it: who may ask, what the answer
/// looks like, who is told the names of the administrators, and when the daemon reads.
/// </summary>
public sealed class PostureEndpointTests : IDisposable
{
    private const string Route = "/v1/machine/posture";

    // A factory per test: each starts the daemon with its own sources.
    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    private Source Kernel { get; } = new("kernel", Protection.SystemIntegrityProtection, Protection.SealedSystemVolume, Protection.Gatekeeper);

    private Source Sharing { get; } = new("sharing", Protection.RemoteLogin, Protection.ScreenSharing);

    private Source Bundles { get; } = new("bundles", Protection.MalwareDefinitions);

    private Source Group { get; } = new("group", Protection.Administrators);

    private void WithAMadeUpMac() => _factory.Sources.AddRange([Kernel, Sharing, Bundles, Group]);

    // The daemon reads as it starts, on its own thread. A test that counts readings waits for the one it expects.
    private static async Task UntilAsync(Func<bool> holds)
    {
        for (var waited = 0; !holds() && waited < 5000; waited += 5)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        Assert.True(holds(), "What was waited for did not happen.");
    }

    [Fact]
    public async Task Posture_is_for_those_who_may_observe()
    {
        WithAMadeUpMac();
        using var nobody = _factory.CreateClient();
        using var controls = await _factory.CreateClientAsync(AccessPermissions.Control);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var both = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.GetAsync(Route)).StatusCode);

        // Permissions are independent: the highest one alone does not include reading.
        Assert.Equal(HttpStatusCode.Forbidden, (await administers.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await both.GetAsync(Route)).StatusCode);
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    public async Task Posture_is_only_read(string method)
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer);

        var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), Route));

        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.MethodNotAllowed, HttpStatusCode.NotFound });
    }

    [Fact]
    public async Task It_answers_every_protection_with_its_reading_its_source_and_when()
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);
        var posture = await response.ReadAsync<PostureDto>();
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(_factory.Time.GetUtcNow(), posture.AsOf);
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Protection), posture.Protections.Select(reading => reading.Protection));

        var integrity = posture.Protections[0];
        Assert.Equal(
            new ProtectionReadingDto(
                Protection.SystemIntegrityProtection, "System integrity protection", ProtectionSense.OnProtects, ReadingState.On, ReadingStanding.Protected,
                "made-up:kernel", _factory.Time.GetUtcNow(), "A made-up answer.", NotReadBecause: null, Version: null, Members: null, MemberNames: null,
                Verified: true, VerifiedOn: "macOS 27.0.1"),
            integrity);

        // Names, not numbers, and the same words a page shows: a person and a program read the same answer.
        using var document = JsonDocument.Parse(body);
        Assert.Equal(["asOf", "protections"], document.RootElement.EnumerateObject().Select(property => property.Name));
        Assert.Equal(
            ["protection", "name", "sense", "state", "standing", "source", "readAt", "detail", "notReadBecause", "version", "members", "memberNames", "verified", "verifiedOn"],
            document.RootElement.GetProperty("protections")[0].EnumerateObject().Select(property => property.Name));
        Assert.Contains("\"detail\":\"A made-up answer.\",\"notReadBecause\":null,\"version\":null,\"members\":null,\"memberNames\":null,\"verified\":true,\"verifiedOn\":\"macOS 27.0.1\"}", body, StringComparison.Ordinal);
        Assert.Contains("{\"protection\":\"SystemIntegrityProtection\",\"name\":\"System integrity protection\",\"sense\":\"OnProtects\",\"state\":\"On\",\"standing\":\"Protected\",\"source\":\"made-up:kernel\"", body, StringComparison.Ordinal);
        Assert.Contains("\"protection\":\"MalwareDefinitions\",\"name\":\"Malware definitions\",\"sense\":\"NotASwitch\",\"state\":\"Version\",\"standing\":\"NotJudged\"", body, StringComparison.Ordinal);
        Assert.Contains("\"version\":\"5300\"", body, StringComparison.Ordinal);

        // What nothing in this daemon reads is in the answer as not read, with the reason.
        var updates = posture.Protections.Single(reading => reading.Protection == Protection.AutomaticUpdateCheck);
        Assert.Equal((ReadingState.NotRead, ReadingStanding.NotRead, NotReadReason.NoSource), (updates.State, updates.Standing, updates.NotReadBecause));
        Assert.Contains("\"state\":\"NotRead\",\"standing\":\"NotRead\"", body, StringComparison.Ordinal);
        Assert.Contains("\"notReadBecause\":\"NoSource\"", body, StringComparison.Ordinal);
        Assert.Contains("\"notReadBecause\":\"NoSource\",\"version\":null,\"members\":null,\"memberNames\":null,\"verified\":false,\"verifiedOn\":null}", body, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: a sharing service that is on is answered as exposed, so that no page can show the
    // danger as a good "On".
    [Fact]
    public async Task A_sharing_service_that_is_on_is_answered_as_exposed()
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);
        var remoteLogin = (await response.ReadAsync<PostureDto>()).Protections.Single(reading => reading.Protection == Protection.RemoteLogin);

        Assert.Equal((ProtectionSense.OnExposes, ReadingState.On, ReadingStanding.Exposed), (remoteLogin.Sense, remoteLogin.State, remoteLogin.Standing));
        Assert.Contains("\"protection\":\"RemoteLogin\",\"name\":\"Remote Login\",\"sense\":\"OnExposes\",\"state\":\"On\",\"standing\":\"Exposed\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: who administers this Mac is named only to a caller that holds Administer. A caller
    // that may observe is told how many there are, and the names are nowhere in what it is sent.
    [Fact]
    public async Task The_names_of_the_administrators_are_given_only_to_a_caller_that_holds_administer()
    {
        WithAMadeUpMac();
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var observesAndControls = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control);
        using var observesAndAdministers = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        foreach (var client in new[] { observes, observesAndControls })
        {
            var response = await client.GetAsync(Route);
            var body = await response.Content.ReadAsStringAsync();
            var administrators = (await response.ReadAsync<PostureDto>()).Protections.Single(reading => reading.Protection == Protection.Administrators);

            Assert.Equal((ReadingState.Members, ReadingStanding.NotJudged, 3), (administrators.State, administrators.Standing, administrators.Members));
            Assert.Null(administrators.MemberNames);
            Assert.Contains("\"members\":3,\"memberNames\":null", body, StringComparison.Ordinal);
            Assert.All(Source.Administrators, name => Assert.DoesNotContain(name, body, StringComparison.Ordinal));
        }

        var named = await (await observesAndAdministers.GetAsync(Route)).ReadAsync<PostureDto>();
        var withNames = named.Protections.Single(reading => reading.Protection == Protection.Administrators);
        Assert.Equal(3, withNames.Members);
        Assert.Equal(Source.Administrators.Order(StringComparer.Ordinal), withNames.MemberNames);

        // One caller being told the names does not change what the next is told.
        var afterwards = await (await observes.GetAsync(Route)).Content.ReadAsStringAsync();
        Assert.All(Source.Administrators, name => Assert.DoesNotContain(name, afterwards, StringComparison.Ordinal));
    }

    // Nothing in a request can ask for the names: not the address, not a header, not a body.
    [Theory]
    [InlineData("/v1/machine/posture?withMemberNames=true")]
    [InlineData("/v1/machine/posture?WithMemberNames=true&memberNames=true&administer=true")]
    public async Task Nothing_in_the_request_can_ask_for_the_names(string address)
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var request = new HttpRequestMessage(HttpMethod.Get, address) { Content = Json.Body(new { withMemberNames = true }) };
        request.Headers.Add("X-With-Member-Names", "true");

        var response = await client.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.All(Source.Administrators, name => Assert.DoesNotContain(name, body, StringComparison.Ordinal));
    }

    // The daemon reads posture as it starts, by itself, and a question is answered from what it keeps: asking
    // costs no reading of this Mac, however often it is asked.
    [Fact]
    public async Task The_daemon_reads_as_it_starts_and_answers_from_what_it_keeps()
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => Kernel.Asked == 1 && Group.Asked == 1);

        for (var asked = 0; asked < 20; asked++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync(Route)).StatusCode);
        }

        Assert.All(new[] { Kernel, Sharing, Bundles, Group }, source => Assert.Equal(1, source.Asked));
    }

    // Every fifteen minutes after that, and not in between.
    [Fact]
    public async Task The_daemon_reads_again_fifteen_minutes_later_and_not_in_between()
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => Kernel.Asked == 1);
        var first = await (await client.GetAsync(Route)).ReadAsync<PostureDto>();

        _factory.Time.Advance(TimeSpan.FromMinutes(15) - TimeSpan.FromSeconds(1));
        await Task.Delay(TimeSpan.FromMilliseconds(150));
        Assert.Equal(1, Kernel.Asked);
        Assert.Equal(first.AsOf, (await (await client.GetAsync(Route)).ReadAsync<PostureDto>()).AsOf);

        Sharing.On = false;
        _factory.Time.Advance(TimeSpan.FromSeconds(1));
        await UntilAsync(() => Kernel.Asked == 2 && Sharing.Asked == 2);
        PostureDto second = first;
        await UntilAsync(() => (second = client.GetAsync(Route).GetAwaiter().GetResult().ReadAsync<PostureDto>().GetAwaiter().GetResult()).AsOf > first.AsOf);

        Assert.Equal(first.AsOf + TimeSpan.FromMinutes(15), second.AsOf);
        var remoteLogin = second.Protections.Single(reading => reading.Protection == Protection.RemoteLogin);
        Assert.Equal((ReadingState.Off, ReadingStanding.Protected), (remoteLogin.State, remoteLogin.Standing));
    }

    // SECURITY INVARIANT: a source that fails or hangs never stops the daemon. What it answers for is not read,
    // the rest is, and the daemon goes on serving.
    [Fact]
    public async Task A_source_that_fails_leaves_the_daemon_serving_and_its_protections_not_read()
    {
        WithAMadeUpMac();
        Kernel.Fails = true;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        await UntilAsync(() => Kernel.Asked == 1 && Sharing.Asked == 1);

        var posture = await (await client.GetAsync(Route)).ReadAsync<PostureDto>();

        var integrity = posture.Protections.Single(reading => reading.Protection == Protection.SystemIntegrityProtection);
        Assert.Equal((ReadingState.NotRead, ReadingStanding.NotRead, NotReadReason.Failed), (integrity.State, integrity.Standing, integrity.NotReadBecause));
        Assert.Equal(ReadingState.On, posture.Protections.Single(reading => reading.Protection == Protection.RemoteLogin).State);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/platform/audit")).StatusCode);

        // And when it is due again the source is asked again, and is read once it answers.
        Kernel.Fails = false;
        _factory.Time.Advance(TimeSpan.FromMinutes(15));
        await UntilAsync(() => Kernel.Asked == 2);
        await UntilAsync(() => client.GetAsync(Route).GetAwaiter().GetResult().ReadAsync<PostureDto>().GetAwaiter().GetResult()
            .Protections.Single(reading => reading.Protection == Protection.SystemIntegrityProtection).State == ReadingState.On);
    }

    // SECURITY INVARIANT: a source is asked on every version of macOS, and a reading is verified only on a
    // version its source was verified on. On another, and where the version cannot be told, the daemon asks the
    // source all the same and answers what it read as unverified: what would stand protected stands
    // "Unverified", an exposure still stands "Exposed", and nothing in the answer says "Protected".
    [Theory]
    [InlineData("27.1", "Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1. ")]
    [InlineData(null, "Read on a macOS whose version could not be told. Its source was verified on macOS 27.0.1, and not on this. ")]
    public async Task On_a_version_of_macOS_a_source_was_not_verified_on_it_is_asked_and_what_it_read_is_answered_as_unverified(string? running, string unverified)
    {
        WithAMadeUpMac();
        _factory.RunningVersion = running;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);
        var posture = await response.ReadAsync<PostureDto>();
        var body = await response.Content.ReadAsStringAsync();

        var read = posture.Protections.Where(reading => reading.NotReadBecause != NotReadReason.NoSource).ToList();
        Assert.Equal(7, read.Count);
        Assert.All(read, reading =>
        {
            Assert.NotEqual(ReadingState.NotRead, reading.State);
            Assert.Equal((false, "macOS 27.0.1"), (reading.Verified, reading.VerifiedOn));
            Assert.StartsWith(unverified, reading.Detail, StringComparison.Ordinal);
        });
        Assert.All(new[] { Kernel, Sharing, Bundles, Group }, source => Assert.Equal(1, source.Asked));

        // The three switches that protect are on, and none of them is answered as protected.
        Assert.Equal(0, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Protected));
        Assert.Equal(3, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Unverified));
        Assert.DoesNotContain("\"standing\":\"Protected\"", body, StringComparison.Ordinal);
        Assert.Contains(
            "{\"protection\":\"SystemIntegrityProtection\",\"name\":\"System integrity protection\",\"sense\":\"OnProtects\",\"state\":\"On\",\"standing\":\"Unverified\",\"source\":\"made-up:kernel\"",
            body,
            StringComparison.Ordinal);
        Assert.Contains("\"verified\":false,\"verifiedOn\":\"macOS 27.0.1\"}", body, StringComparison.Ordinal);

        // An exposure is answered as one wherever it was read, and a version and a group are told as they are.
        var remoteLogin = posture.Protections.Single(reading => reading.Protection == Protection.RemoteLogin);
        Assert.Equal((ReadingState.On, ReadingStanding.Exposed, false), (remoteLogin.State, remoteLogin.Standing, remoteLogin.Verified));
        Assert.Equal(ReadingStanding.NotJudged, posture.Protections.Single(reading => reading.Protection == Protection.MalwareDefinitions).Standing);
        Assert.Equal(3, posture.Protections.Single(reading => reading.Protection == Protection.Administrators).Members);

        // Nothing gives the reason that said a source was not asked.
        Assert.DoesNotContain("OutsideVerifiedBuilds", body, StringComparison.Ordinal);
    }

    // Reading posture is not a control action: nothing of it is in the audit trail.
    [Fact]
    public async Task Reading_posture_leaves_nothing_in_the_audit_trail()
    {
        WithAMadeUpMac();
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        await client.GetAsync(Route);
        await client.GetAsync(Route);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();

        Assert.Equal([ControlActionKind.IssueAccessToken], audit.Entries.Select(entry => entry.Action));
    }

    /// <summary>A made-up source: it says what a test tells it to, and counts how often it was asked.</summary>
    private sealed class Source(string name, params Protection[] protections) : IProtectionSource
    {
        public static readonly string[] Administrators = ["root", "avery-admin", "blake-admin"];

        private int _asked;

        public int Asked => Volatile.Read(ref _asked);

        public bool On { get; set; } = true;

        public bool Fails { get; set; }

        public string Name => name;

        public IReadOnlyList<SourcedProtection> Answers { get; } = [.. protections.Select(protection => new SourcedProtection(protection, $"made-up:{name}"))];

        public VerifiedVersions VerifiedOn { get; } = VerifiedVersions.Of("27.0.1", "27.0.1");

        public IReadOnlyList<Reading> Read(DateTimeOffset at)
        {
            Interlocked.Increment(ref _asked);
            return Fails
                ? throw new InvalidOperationException("A defect in the made-up source.")
                : [.. Answers.Select(answered => ProtectionFacts.Of(answered.Protection).Tells switch
                {
                    ReadingState.Version => Reading.Versioned(answered.Protection, DataVersion.Create("5300").Value, answered.Source, at, "A made-up version."),
                    ReadingState.Members => Reading.OfMembers(answered.Protection, [.. Administrators.Select(member => AccountName.Create(member).Value)], answered.Source, at, "3 accounts are in the group."),
                    _ => Reading.Switched(answered.Protection, On, answered.Source, at, "A made-up answer."),
                })];
        }
    }
}
