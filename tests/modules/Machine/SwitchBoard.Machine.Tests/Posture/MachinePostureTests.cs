using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;

namespace SwitchBoard.Machine.Tests.Posture;

public sealed class MachinePostureTests
{
    private static readonly DateTimeOffset At = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);

    // The protections there are, written down: one that is added, taken away, or moved changes this on purpose.
    [Fact]
    public void The_protections_are_these_in_the_order_a_person_reads_them()
    {
        Assert.Equal(
            [
                (Protection.SystemIntegrityProtection, "System integrity protection", ProtectionSense.OnProtects),
                (Protection.SealedSystemVolume, "Sealed system volume", ProtectionSense.OnProtects),
                (Protection.Gatekeeper, "Gatekeeper", ProtectionSense.OnProtects),
                (Protection.MalwareDefinitions, "Malware definitions", ProtectionSense.NotASwitch),
                (Protection.MalwareRemover, "Malware remover", ProtectionSense.NotASwitch),
                (Protection.AutomaticUpdateCheck, "Automatic check for updates", ProtectionSense.OnProtects),
                (Protection.AutomaticUpdateDownload, "Automatic download of updates", ProtectionSense.OnProtects),
                (Protection.AutomaticSystemUpdates, "Automatic installation of macOS updates", ProtectionSense.OnProtects),
                (Protection.AutomaticConfigurationData, "Automatic installation of configuration data", ProtectionSense.OnProtects),
                (Protection.AutomaticCriticalUpdates, "Automatic installation of critical updates", ProtectionSense.OnProtects),
                (Protection.RemoteLogin, "Remote Login", ProtectionSense.OnExposes),
                (Protection.ScreenSharing, "Screen Sharing", ProtectionSense.OnExposes),
                (Protection.RemoteManagement, "Remote Management", ProtectionSense.OnExposes),
                (Protection.FileSharing, "File Sharing", ProtectionSense.OnExposes),
                (Protection.RemoteAppleEvents, "Remote Apple Events", ProtectionSense.OnExposes),
                (Protection.AutomaticLogin, "Automatic login", ProtectionSense.OnExposes),
                (Protection.GuestAccount, "Guest account", ProtectionSense.OnExposes),
                (Protection.Administrators, "Administrators", ProtectionSense.NotASwitch),
            ],
            ProtectionFacts.All.Select(facts => (facts.Protection, facts.Name, facts.Sense)));
    }

    [Fact]
    public void Every_protection_there_is_has_its_facts_exactly_once()
    {
        Assert.Equal(Enum.GetValues<Protection>().Order(), ProtectionFacts.All.Select(facts => facts.Protection).Order());
        Assert.All(Enum.GetValues<Protection>(), protection => Assert.Equal(protection, ProtectionFacts.Of(protection).Protection));
        Assert.Equal(ProtectionFacts.All.Count, ProtectionFacts.All.Select(facts => facts.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());

        // What is not a switch says what a reading of it holds, and a switch does not.
        Assert.All(ProtectionFacts.All, facts => Assert.Equal(facts.IsSwitch, facts.Tells is null));
        Assert.Equal(ReadingState.Version, ProtectionFacts.Of(Protection.MalwareDefinitions).Tells);
        Assert.Equal(ReadingState.Version, ProtectionFacts.Of(Protection.MalwareRemover).Tells);
        Assert.Equal(ReadingState.Members, ProtectionFacts.Of(Protection.Administrators).Tells);
        Assert.Throws<ArgumentOutOfRangeException>(() => ProtectionFacts.Of((Protection)0));
    }

    [Fact]
    public void Posture_is_every_protections_latest_reading_and_when_they_were_taken()
    {
        var readings = ProtectionFacts.All
            .Where(facts => facts.IsSwitch)
            .Select(facts => Reading.Switched(facts.Protection, on: true, "made up", At, "On."))
            .Reverse();

        var posture = MachinePosture.From(At.AddSeconds(1), readings);

        Assert.Equal(At.AddSeconds(1), posture.AsOf);
        Assert.Equal(ProtectionFacts.All.Select(facts => facts.Protection), posture.Readings.Select(reading => reading.Protection));
        Assert.Equal(ReadingState.On, posture.Of(Protection.Gatekeeper).State);
    }

    // A protection nothing read is in the answer all the same, as not read. Left out, it would look like
    // nothing to worry about.
    [Fact]
    public void A_protection_that_nothing_read_is_there_as_not_read()
    {
        var posture = MachinePosture.From(At, [Reading.Switched(Protection.Gatekeeper, on: false, "made up", At, "Off.")]);

        Assert.Equal(Enum.GetValues<Protection>().Length, posture.Readings.Count);
        Assert.Equal(ReadingState.Off, posture.Of(Protection.Gatekeeper).State);
        Assert.All(posture.Readings.Where(reading => reading.Protection != Protection.Gatekeeper), reading =>
        {
            Assert.Equal(ReadingState.NotRead, reading.State);
            Assert.Equal(NotReadReason.NoSource, reading.NotReadBecause);
            Assert.Equal(At, reading.At);
            Assert.Equal("Nothing in this program reads it.", reading.Detail);
        });
    }

    [Fact]
    public void Two_readings_of_one_protection_are_a_mistake_in_how_the_program_is_put_together()
    {
        var twice = new[]
        {
            Reading.Switched(Protection.Gatekeeper, on: true, "one source", At, "On."),
            Reading.Switched(Protection.Gatekeeper, on: false, "another source", At, "Off."),
        };

        Assert.Throws<ArgumentException>(() => MachinePosture.From(At, twice));
    }

    // SECURITY INVARIANT: a count of what is protected never includes an unverified reading. What is counted is
    // how a reading stands, and an unverified reading does not stand protected: on a version of macOS nobody
    // verified, a Mac with every switch the right way has nothing counted as protected.
    [Fact]
    public void What_is_protected_is_counted_without_what_is_unverified()
    {
        var verifiedOn = VerifiedVersions.Of("27.0.1", "27.0.1");
        var theRightWay = ProtectionFacts.All
            .Where(facts => facts.IsSwitch)
            .Select(facts => Reading.Switched(facts.Protection, on: facts.Sense == ProtectionSense.OnProtects, "made up", At, "A made-up answer."))
            .ToList();
        CSharpFunctionalExtensions.Maybe<MacOSVersion> Runs(string version) => MacOSVersion.Create(version).Value;

        var verified = MachinePosture.From(At, theRightWay.Select(reading => reading.TakenOn(Runs("27.0.1"), verifiedOn)));
        var onAnotherVersion = MachinePosture.From(At, theRightWay.Select(reading => reading.TakenOn(Runs("27.1"), verifiedOn)));
        var whereTheVersionCouldNotBeTold = MachinePosture.From(At, theRightWay.Select(reading => reading.TakenOn(CSharpFunctionalExtensions.Maybe<MacOSVersion>.None, verifiedOn)));
        var takenByNobody = MachinePosture.From(At, theRightWay);
        var mixed = MachinePosture.From(At, theRightWay.Select((reading, index) => reading.TakenOn(Runs(index < 5 ? "27.0.1" : "27.1"), verifiedOn)));

        Assert.Equal((15, 0), (verified.Count(ReadingStanding.Protected), verified.Count(ReadingStanding.Unverified)));
        Assert.All(new[] { onAnotherVersion, whereTheVersionCouldNotBeTold, takenByNobody }, posture =>
        {
            Assert.Equal(0, posture.Count(ReadingStanding.Protected));
            Assert.Equal(15, posture.Count(ReadingStanding.Unverified));
            Assert.DoesNotContain(posture.Readings, reading => reading.Standing == ReadingStanding.Protected);
        });
        Assert.Equal((5, 10), (mixed.Count(ReadingStanding.Protected), mixed.Count(ReadingStanding.Unverified)));

        // Every reading is counted once, under how it stands: the three that are no switches were read by nothing here.
        Assert.All(new[] { verified, onAnotherVersion, mixed }, posture =>
            Assert.Equal(posture.Readings.Count, Enum.GetValues<ReadingStanding>().Sum(posture.Count)));
        Assert.Equal(3, verified.Count(ReadingStanding.NotRead));
    }

    // An exposure is counted as one wherever it was read.
    [Fact]
    public void What_is_exposed_is_counted_whether_it_is_verified_or_not()
    {
        var verifiedOn = VerifiedVersions.Of("27.0.1", "27.0.1");
        var exposed = Reading.Switched(Protection.RemoteLogin, on: true, "made up", At, "launchd is told to run it.");

        var posture = MachinePosture.From(At, [exposed.TakenOn(MacOSVersion.Create("28").Value, verifiedOn)]);

        Assert.Equal((1, 0, 0), (posture.Count(ReadingStanding.Exposed), posture.Count(ReadingStanding.Protected), posture.Count(ReadingStanding.Unverified)));
    }
}
