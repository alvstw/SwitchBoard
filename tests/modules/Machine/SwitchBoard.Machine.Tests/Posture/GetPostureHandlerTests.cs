using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Machine.Application.Posture;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Tests.Fakes;

namespace SwitchBoard.Machine.Tests.Posture;

/// <summary>The one use case of posture, as a function, with sources a test writes.</summary>
public sealed class GetPostureHandlerTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));

    private PostureRecord Record(params FakeSource[] sources) => Record(FakeRunningSystem.Verified, sources);

    private PostureRecord Record(FakeRunningSystem system, params FakeSource[] sources) => new(sources, system, _time, new RecordingLogger<PostureRecord>());

    private static FakeSource[] MadeUpMac() =>
    [
        new FakeSource("kernel", Protection.SystemIntegrityProtection, Protection.SealedSystemVolume, Protection.Gatekeeper),
        new FakeSource("bundles", Protection.MalwareDefinitions, Protection.MalwareRemover),
        new FakeSource("sharing", Protection.RemoteLogin, Protection.ScreenSharing, Protection.RemoteManagement, Protection.FileSharing, Protection.RemoteAppleEvents),
        new FakeSource("group", Protection.Administrators),
    ];

    [Fact]
    public async Task It_answers_every_protections_latest_reading_and_when_they_were_taken()
    {
        var answer = await GetPostureHandler.Handle(new GetPosture(), Record(MadeUpMac()), CancellationToken.None);

        var posture = answer.Value;
        Assert.Equal(_time.GetUtcNow(), posture.AsOf);
        Assert.Equal(Enum.GetValues<Protection>(), posture.Protections.Select(reading => reading.Protection).Order());
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Name), posture.Protections.Select(reading => reading.Name));
        Assert.All(posture.Protections, reading => Assert.Equal(_time.GetUtcNow(), reading.ReadAt));

        var integrity = posture.Protections.Single(reading => reading.Protection == Protection.SystemIntegrityProtection);
        Assert.Equal(
            new ProtectionReadingDto(
                Protection.SystemIntegrityProtection, "System integrity protection", ProtectionSense.OnProtects, ReadingState.On, ReadingStanding.Protected,
                "fake:kernel", _time.GetUtcNow(), "A made-up answer.", NotReadBecause: null, Version: null, Members: null, MemberNames: null,
                Verified: true, VerifiedOn: "macOS 27.0.1"),
            integrity);

        var definitions = posture.Protections.Single(reading => reading.Protection == Protection.MalwareDefinitions);
        Assert.Equal((ReadingState.Version, ReadingStanding.NotJudged, "5300"), (definitions.State, definitions.Standing, definitions.Version));

        // What nothing read is in the answer as not read, with the reason, and with no versions to show.
        var updates = posture.Protections.Single(reading => reading.Protection == Protection.AutomaticUpdateCheck);
        Assert.Equal((ReadingState.NotRead, ReadingStanding.NotRead, NotReadReason.NoSource), (updates.State, updates.Standing, updates.NotReadBecause));
        Assert.Equal((false, null), (updates.Verified, updates.VerifiedOn));
    }

    // SECURITY INVARIANT: what was read on a version of macOS nobody verified is answered as unverified, with
    // the versions its source was verified on, and never as protected. Whoever counts what is protected in the
    // answer counts none of it, and an exposure is answered as exposed all the same.
    [Theory]
    [InlineData("27.1")]
    [InlineData(null)]
    public async Task What_was_read_on_a_version_nobody_verified_is_answered_as_unverified_and_never_as_protected(string? running)
    {
        var answer = await GetPostureHandler.Handle(new GetPosture(WithMemberNames: true), Record(new FakeRunningSystem(running), MadeUpMac()), CancellationToken.None);

        var posture = answer.Value;
        var read = posture.Protections.Where(reading => reading.NotReadBecause != NotReadReason.NoSource).ToList();
        Assert.Equal(11, read.Count);
        Assert.All(read, reading =>
        {
            Assert.False(reading.Verified);
            Assert.Equal("macOS 27.0.1", reading.VerifiedOn);
            Assert.StartsWith(running is null ? "Read on a macOS whose version could not be told." : "Read on macOS 27.1, which its source was not verified on: it was verified on macOS 27.0.1.", reading.Detail, StringComparison.Ordinal);
        });

        Assert.Equal(0, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Protected));
        var integrity = posture.Protections.Single(reading => reading.Protection == Protection.SystemIntegrityProtection);
        Assert.Equal((ReadingState.On, ReadingStanding.Unverified), (integrity.State, integrity.Standing));
        Assert.Equal(3, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Unverified));
        Assert.Equal(5, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Exposed));

        // A version and a group are told and not judged, as they are when verified, and carry the mark.
        var administrators = posture.Protections.Single(reading => reading.Protection == Protection.Administrators);
        Assert.Equal((ReadingState.Members, ReadingStanding.NotJudged, 2, false), (administrators.State, administrators.Standing, administrators.Members, administrators.Verified));
        Assert.Equal(["avery", "blake"], administrators.MemberNames);
    }

    // On a version its sources were verified on, what stands protected is counted, and nothing is unverified.
    [Fact]
    public async Task What_was_read_on_a_verified_version_is_answered_as_verified()
    {
        var posture = (await GetPostureHandler.Handle(new GetPosture(), Record(MadeUpMac()), CancellationToken.None)).Value;

        Assert.Equal(3, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Protected));
        Assert.Equal(0, posture.Protections.Count(reading => reading.Standing == ReadingStanding.Unverified));
        Assert.All(posture.Protections.Where(reading => reading.NotReadBecause != NotReadReason.NoSource), reading => Assert.Equal((true, "macOS 27.0.1"), (reading.Verified, reading.VerifiedOn)));
    }

    // SECURITY INVARIANT: a sharing service that is on is answered as exposed. Whatever shows the answer goes
    // by how it stands, so a danger is never shown as a good "On".
    [Fact]
    public async Task A_sharing_service_that_is_on_is_answered_as_exposed()
    {
        var answer = await GetPostureHandler.Handle(new GetPosture(), Record(MadeUpMac()), CancellationToken.None);

        var remoteLogin = answer.Value.Protections.Single(reading => reading.Protection == Protection.RemoteLogin);

        Assert.Equal(ProtectionSense.OnExposes, remoteLogin.Sense);
        Assert.Equal(ReadingState.On, remoteLogin.State);
        Assert.Equal(ReadingStanding.Exposed, remoteLogin.Standing);
    }

    // SECURITY INVARIANT: who administers this Mac leaves the module only when the message says whoever asked
    // may see it. Otherwise the answer says how many, and names nobody anywhere in it.
    [Fact]
    public async Task Who_administers_is_named_only_when_the_message_says_the_asker_may_see_it()
    {
        var record = Record(MadeUpMac());

        var plain = (await GetPostureHandler.Handle(new GetPosture(), record, CancellationToken.None)).Value;
        var withNames = (await GetPostureHandler.Handle(new GetPosture(WithMemberNames: true), record, CancellationToken.None)).Value;

        var counted = plain.Protections.Single(reading => reading.Protection == Protection.Administrators);
        Assert.Equal((ReadingState.Members, 2), (counted.State, counted.Members));
        Assert.Null(counted.MemberNames);
        Assert.DoesNotContain("avery", System.Text.Json.JsonSerializer.Serialize(plain), StringComparison.Ordinal);
        Assert.DoesNotContain("blake", System.Text.Json.JsonSerializer.Serialize(plain), StringComparison.Ordinal);

        var named = withNames.Protections.Single(reading => reading.Protection == Protection.Administrators);
        Assert.Equal(2, named.Members);
        Assert.Equal(["avery", "blake"], named.MemberNames);

        // Asking with the names does not change what one who asks without them is given afterwards.
        var again = (await GetPostureHandler.Handle(new GetPosture(), record, CancellationToken.None)).Value;
        Assert.Null(again.Protections.Single(reading => reading.Protection == Protection.Administrators).MemberNames);
    }

    [Fact]
    public void A_message_that_does_not_say_so_does_not_ask_for_names()
    {
        Assert.False(new GetPosture().WithMemberNames);
    }

    // A group that was not read has no count and no names, whoever asks.
    [Fact]
    public async Task A_group_that_was_not_read_has_neither_a_count_nor_names()
    {
        var group = new FakeSource("group", Protection.Administrators) { Answer = _ => throw new IOException("Refused.") };

        var answer = await GetPostureHandler.Handle(new GetPosture(WithMemberNames: true), Record(group), CancellationToken.None);

        var administrators = answer.Value.Protections.Single(reading => reading.Protection == Protection.Administrators);
        Assert.Equal(ReadingState.NotRead, administrators.State);
        Assert.Null(administrators.Members);
        Assert.Null(administrators.MemberNames);
    }

    // In a program that runs and ends nothing has been read when the question comes, so posture is read then,
    // once. In one that keeps reading, the question waits for nothing and asks no source.
    [Fact]
    public async Task Asked_where_nothing_was_read_yet_it_reads_once_and_afterwards_answers_from_what_is_kept()
    {
        var sources = MadeUpMac();
        var record = Record(sources);

        var first = (await GetPostureHandler.Handle(new GetPosture(), record, CancellationToken.None)).Value;
        _time.Advance(TimeSpan.FromMinutes(5));
        var second = (await GetPostureHandler.Handle(new GetPosture(), record, CancellationToken.None)).Value;

        Assert.All(sources, source => Assert.Equal(1, source.Asked));
        Assert.Equal(first.AsOf, second.AsOf);
    }
}
