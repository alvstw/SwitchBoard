using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;

namespace SwitchBoard.Integration.Tests;

/// <summary>
/// Posture as the composed program has it: the sources the adapter brings, and the query through the generated
/// pipeline. The query here reads the Mac the tests run on, so nothing is asserted of what that Mac says: only
/// that every protection is answered for.
/// </summary>
public sealed class MachinePostureCompositionTests
{
    // Two sources for one protection stop the program as it is put together, and a protection nothing answers
    // for is "not read" for ever without a word. So what the composed program answers for is written down.
    [Fact]
    public async Task The_composed_program_has_one_source_for_each_protection()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var answered = await store.InScopeAsync<IEnumerable<IProtectionSource>, List<Protection>>(
            sources => Task.FromResult(sources.SelectMany(source => source.Answers).Select(answer => answer.Protection).ToList()));

        Assert.Equal(
            [
                Protection.SystemIntegrityProtection, Protection.SealedSystemVolume, Protection.Gatekeeper,
                Protection.MalwareDefinitions, Protection.MalwareRemover,
                Protection.AutomaticUpdateCheck, Protection.AutomaticUpdateDownload, Protection.AutomaticSystemUpdates,
                Protection.AutomaticConfigurationData, Protection.AutomaticCriticalUpdates,
                Protection.RemoteLogin, Protection.ScreenSharing, Protection.FileSharing, Protection.RemoteAppleEvents, Protection.RemoteManagement,
                Protection.AutomaticLogin, Protection.GuestAccount,
                Protection.Administrators,
            ],
            answered);
        Assert.Equal(Enum.GetValues<Protection>().Order(), answered.Order());
    }

    [Fact]
    public async Task The_composed_program_knows_which_macOS_it_runs_on()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var version = await store.InScopeAsync<IRunningSystem, CSharpFunctionalExtensions.Maybe<MacOSVersion>>(system => Task.FromResult(system.Version()));

        Assert.True(version.HasValue);
    }

    // Through the bus, as a program asks: a program that runs and ends has read nothing when the question
    // comes, so posture is read then, and every protection is in the answer.
    [Fact]
    public async Task Asked_through_the_bus_it_answers_for_every_protection()
    {
        await using var store = await TemporaryStore.CreateAsync(migrate: false);

        var answer = await store.RequestAsync(new GetPosture());

        var posture = answer.Value;
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Protection), posture.Protections.Select(reading => reading.Protection));
        Assert.All(posture.Protections, reading =>
        {
            Assert.NotEqual(NotReadReason.NoSource, reading.NotReadBecause);
            Assert.NotEmpty(reading.Source);
            Assert.NotEmpty(reading.Detail);
            Assert.Null(reading.MemberNames);
            Assert.Equal(reading.State == ReadingState.NotRead, reading.NotReadBecause is not null);
        });

        // Asked again, it answers from what it keeps.
        Assert.Equal(posture.AsOf, (await store.RequestAsync(new GetPosture())).Value.AsOf);
    }
}
