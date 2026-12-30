using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Domain.Tampering;

namespace SwitchBoard.Machine.Tests;

public sealed class MachineDomainTests
{
    private static readonly DateTimeOffset FixedUtc = new(2026, 12, 12, 6, 0, 0, TimeSpan.Zero);

    [Fact]
    public void ProtectionFacts_CoversAll18ProtectionsWithCorrectSenses()
    {
        var allProtections = Enum.GetValues<Protection>();
        Assert.Equal(18, allProtections.Length);
        Assert.Equal(18, ProtectionFacts.All.Count);

        foreach (var protection in allProtections)
        {
            var facts = ProtectionFacts.Of(protection);
            Assert.Equal(protection, facts.Protection);
            Assert.Equal(facts.Sense != ProtectionSense.NotASwitch, facts.IsSwitch);
        }

        Protection[] expectedOnProtects =
        [
            Protection.SystemIntegrityProtection,
            Protection.SealedSystemVolume,
            Protection.Gatekeeper,
            Protection.AutomaticUpdateCheck,
            Protection.AutomaticUpdateDownload,
            Protection.AutomaticSystemUpdates,
            Protection.AutomaticConfigurationData,
            Protection.AutomaticCriticalUpdates,
        ];

        Protection[] expectedOnExposes =
        [
            Protection.RemoteLogin,
            Protection.ScreenSharing,
            Protection.RemoteManagement,
            Protection.FileSharing,
            Protection.RemoteAppleEvents,
            Protection.AutomaticLogin,
            Protection.GuestAccount,
        ];

        Protection[] expectedNotASwitch =
        [
            Protection.MalwareDefinitions,
            Protection.MalwareRemover,
            Protection.Administrators,
        ];

        Assert.Equal(8, expectedOnProtects.Length);
        Assert.Equal(7, expectedOnExposes.Length);
        Assert.Equal(3, expectedNotASwitch.Length);

        Assert.All(expectedOnProtects, p => Assert.Equal(ProtectionSense.OnProtects, ProtectionFacts.Of(p).Sense));
        Assert.All(expectedOnExposes, p => Assert.Equal(ProtectionSense.OnExposes, ProtectionFacts.Of(p).Sense));
        Assert.All(expectedNotASwitch, p => Assert.Equal(ProtectionSense.NotASwitch, ProtectionFacts.Of(p).Sense));

        Assert.Equal(ReadingState.Version, ProtectionFacts.Of(Protection.MalwareDefinitions).Tells);
        Assert.Equal(ReadingState.Version, ProtectionFacts.Of(Protection.MalwareRemover).Tells);
        Assert.Equal(ReadingState.Members, ProtectionFacts.Of(Protection.Administrators).Tells);
    }

    [Fact]
    public void PostureReading_ConservativeStandingInvariants()
    {
        var verifiedOn = VerifiedVersions.Of("27.0", "27.2");
        var v271 = MacOSVersion.Create("27.1").Value;
        var v280 = MacOSVersion.Create("28.0").Value;

        // Verified OnProtects + On => Protected
        var sipProtected = PostureReading
            .Switched(Protection.SystemIntegrityProtection, on: true, "csrutil", FixedUtc, "enabled")
            .TakenOn(v271, verifiedOn);
        Assert.True(sipProtected.Verified);
        Assert.Equal(ReadingStanding.Protected, sipProtected.Standing);

        // Unverified OnProtects + On => Unverified (never Protected)
        var ssvUnverified = PostureReading
            .Switched(Protection.SealedSystemVolume, on: true, "diskutil", FixedUtc, "enabled")
            .TakenOn(v280, verifiedOn);
        Assert.False(ssvUnverified.Verified);
        Assert.Equal(ReadingStanding.Unverified, ssvUnverified.Standing);
        Assert.Contains("not verified", ssvUnverified.Detail, StringComparison.Ordinal);

        // Unknown macOS version => Unverified
        var autoUpdateUnknownOs = PostureReading
            .Switched(Protection.AutomaticUpdateCheck, on: true, "softwareupdate", FixedUtc, "enabled")
            .TakenOn(null, verifiedOn);
        Assert.False(autoUpdateUnknownOs.Verified);
        Assert.Equal(ReadingStanding.Unverified, autoUpdateUnknownOs.Standing);

        // OnExposes + On => Exposed even when unverified
        var sshExposed = PostureReading
            .Switched(Protection.RemoteLogin, on: true, "remote-login-probe", FixedUtc, "enabled")
            .TakenOn(v280, verifiedOn);
        Assert.False(sshExposed.Verified);
        Assert.Equal(ReadingStanding.Exposed, sshExposed.Standing);

        // NotRead => NotRead
        var unread = PostureReading.NotRead(Protection.Gatekeeper, NotReadReason.Refused, "spctl", FixedUtc, "refused");
        Assert.Equal(ReadingState.NotRead, unread.State);
        Assert.Equal(NotReadReason.Refused, unread.NotReadBecause);
        Assert.Equal(ReadingStanding.NotRead, unread.Standing);

        var posture = MachinePosture.From(FixedUtc, [sipProtected, ssvUnverified, autoUpdateUnknownOs, sshExposed, unread]);
        Assert.Equal(18, posture.Readings.Count);
        Assert.Equal(1, posture.Count(ReadingStanding.Protected));
        Assert.Equal(2, posture.Count(ReadingStanding.Unverified));
        Assert.Equal(1, posture.Count(ReadingStanding.Exposed));
        Assert.Equal(14, posture.Count(ReadingStanding.NotRead));

        var onlyExposed = Assert.Single(posture.ExposedProtections());
        Assert.Equal(Protection.RemoteLogin, onlyExposed);
    }

    [Fact]
    public void MachinePosture_ConservativeStandingAcrossAll18Protections()
    {
        var verifiedOn = VerifiedVersions.Of("27.0", "27.2");
        var v271 = MacOSVersion.Create("27.1").Value;
        var v280 = MacOSVersion.Create("28.0").Value;

        // 1. All 18 read cleanly on a verified macOS version with safe switch states
        var allSafeVerified = BuildAllReadings(v271, verifiedOn, exposeSwitches: false);
        Assert.Equal(18, allSafeVerified.Readings.Count);
        Assert.Equal(15, allSafeVerified.Count(ReadingStanding.Protected));
        Assert.Equal(3, allSafeVerified.Count(ReadingStanding.NotJudged));
        Assert.Equal(0, allSafeVerified.Count(ReadingStanding.Exposed));
        Assert.Equal(0, allSafeVerified.Count(ReadingStanding.Unverified));
        Assert.Equal(0, allSafeVerified.Count(ReadingStanding.NotRead));
        Assert.Empty(allSafeVerified.ExposedProtections());

        // 2. Same safe switch states on an unverified macOS version -> Unverified (never Protected)
        var allSafeUnverified = BuildAllReadings(v280, verifiedOn, exposeSwitches: false);
        Assert.Equal(0, allSafeUnverified.Count(ReadingStanding.Protected));
        Assert.Equal(15, allSafeUnverified.Count(ReadingStanding.Unverified));
        Assert.Equal(3, allSafeUnverified.Count(ReadingStanding.NotJudged));
        Assert.Equal(0, allSafeUnverified.Count(ReadingStanding.Exposed));
        Assert.Equal(0, allSafeUnverified.Count(ReadingStanding.NotRead));

        // 3. All 15 switch protections in their exposed states stand Exposed even on unverified or unknown macOS
        var allExposedUnverified = BuildAllReadings(v280, verifiedOn, exposeSwitches: true);
        Assert.Equal(15, allExposedUnverified.Count(ReadingStanding.Exposed));
        Assert.Equal(0, allExposedUnverified.Count(ReadingStanding.Protected));
        Assert.Equal(0, allExposedUnverified.Count(ReadingStanding.Unverified));
        Assert.Equal(3, allExposedUnverified.Count(ReadingStanding.NotJudged));
        Assert.Equal(15, allExposedUnverified.ExposedProtections().Count);

        var allExposedUnknownOs = BuildAllReadings(null, verifiedOn, exposeSwitches: true);
        Assert.Equal(15, allExposedUnknownOs.Count(ReadingStanding.Exposed));
        Assert.Equal(0, allExposedUnknownOs.Count(ReadingStanding.Protected));

        // 4. Empty reading list fills all 18 protections as NotRead (NoSource)
        var allUnread = MachinePosture.From(FixedUtc, []);
        Assert.Equal(18, allUnread.Readings.Count);
        Assert.Equal(18, allUnread.Count(ReadingStanding.NotRead));
        Assert.Equal(0, allUnread.Count(ReadingStanding.Protected));
        Assert.All(allUnread.Readings, reading =>
        {
            Assert.Equal(ReadingState.NotRead, reading.State);
            Assert.Equal(ReadingStanding.NotRead, reading.Standing);
            Assert.Equal(NotReadReason.NoSource, reading.NotReadBecause);
        });

        // 5. NotRead stamped with TakenOn stays NotRead and preserves original detail without unverified prefix
        var unreadTaken = PostureReading
            .NotRead(Protection.Gatekeeper, NotReadReason.NoAnswerInTime, "spctl", FixedUtc, "timed out")
            .TakenOn(v280, verifiedOn);
        Assert.Equal(ReadingStanding.NotRead, unreadTaken.Standing);
        Assert.Equal("timed out", unreadTaken.Detail);

        // 6. Duplicate reading for one protection is rejected
        var dup1 = PostureReading.Switched(Protection.Gatekeeper, on: true, "spctl", FixedUtc, "on");
        var dup2 = PostureReading.Switched(Protection.Gatekeeper, on: false, "spctl", FixedUtc, "off");
        Assert.Throws<ArgumentException>(() => MachinePosture.From(FixedUtc, [dup1, dup2]));
    }

    [Fact]
    public void VerifiedVersions_AndMacOSVersion_CoverRangeConservatively()
    {
        var range = VerifiedVersions.Of("27.0", "27.2");
        Assert.True(range.Covers(MacOSVersion.Create("27.0").Value));
        Assert.True(range.Covers(MacOSVersion.Create("27.1").Value));
        Assert.True(range.Covers(MacOSVersion.Create("27.2").Value));
        Assert.True(range.Covers(MacOSVersion.Create("27.2.9").Value));
        Assert.False(range.Covers(MacOSVersion.Create("26.9").Value));
        Assert.False(range.Covers(MacOSVersion.Create("27.3").Value));
        Assert.False(range.Covers(MacOSVersion.Create("28.0").Value));
        Assert.False(range.Covers(null));
        Assert.Equal("macOS 27.0 to 27.2", range.ToString());

        var single = VerifiedVersions.Of("27.1", "27.1");
        Assert.Equal("macOS 27.1", single.ToString());

        var patchRange = VerifiedVersions.Of("27.1.2", "27.1.4");
        Assert.False(patchRange.Covers(MacOSVersion.Create("27.1.1").Value));
        Assert.True(patchRange.Covers(MacOSVersion.Create("27.1.2").Value));
        Assert.True(patchRange.Covers(MacOSVersion.Create("27.1.4").Value));
        Assert.False(patchRange.Covers(MacOSVersion.Create("27.1.5").Value));

        var inverted = VerifiedVersions.Create("27.2", "27.0");
        Assert.True(inverted.IsFailure);
        Assert.IsType<InvalidValueError>(inverted.Error);

        Assert.IsType<InvalidValueError>(MacOSVersion.Create(null).Error);
        Assert.IsType<InvalidValueError>(MacOSVersion.Create(string.Empty).Error);
        Assert.IsType<InvalidValueError>(MacOSVersion.Create("27.1.2.3").Error);
        Assert.IsType<InvalidValueError>(MacOSVersion.Create("27.a").Error);
    }

    [Fact]
    public void MemberIdentityAndWatchedMember_RedactSensitiveStringsInToString()
    {
        var id = MemberIdentity.Create("/Library/SystemAgents/com.example.agent.plist").Value;
        var fp = Fingerprint.Of("example-bytes"u8);
        var member = new WatchedMember(id, fp, "Sensitive Display Detail");

        Assert.Equal("a member's identity", id.ToString());
        Assert.Equal("a member of a watched set", member.ToString());
        Assert.DoesNotContain("SystemAgents", id.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("com.example.agent.plist", id.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("SystemAgents", member.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(fp.Value, member.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("Sensitive Display Detail", member.ToString(), StringComparison.Ordinal);

        Assert.IsType<InvalidValueError>(MemberIdentity.Create(null).Error);
        Assert.IsType<InvalidValueError>(MemberIdentity.Create(string.Empty).Error);
        Assert.IsType<InvalidValueError>(MemberIdentity.Create(" leading").Error);
        Assert.IsType<InvalidValueError>(MemberIdentity.Create("trailing ").Error);
        Assert.IsType<InvalidValueError>(MemberIdentity.Create("bad\nidentity").Error);
        Assert.IsType<InvalidValueError>(MemberIdentity.Create(new string('a', TamperingLimits.MaxIdentityLength + 1)).Error);
    }

    [Fact]
    public void SetReading_CleansAndBoundsDetailWithoutChangingInventoryDigest()
    {
        var firstId = MemberIdentity.Create("com.example.alpha").Value;
        var secondId = MemberIdentity.Create("com.example.beta").Value;
        var thirdId = MemberIdentity.Create("com.example.gamma").Value;
        var fp = Fingerprint.Of("payload"u8);
        var os = MacOSVersion.Create("27.1").Value;

        var longDetail = new string('d', TamperingLimits.MaxDetailLength + 25);
        var withDetails = SetReading.Of(
            WatchedSet.LaunchItems,
            [
                new WatchedMember(firstId, fp, "  line1\nline2\t  "),
                new WatchedMember(secondId, fp, "   \r\n  "),
                new WatchedMember(thirdId, fp, longDetail),
            ],
            "src",
            FixedUtc,
            "3 members");
        var withoutDetails = SetReading.Of(
            WatchedSet.LaunchItems,
            [
                new WatchedMember(firstId, fp),
                new WatchedMember(secondId, fp),
                new WatchedMember(thirdId, fp),
            ],
            "src",
            FixedUtc,
            "3 members");

        Assert.Equal("line1 line2", withDetails.Members[0].Detail);
        Assert.Null(withDetails.Members[1].Detail);
        Assert.Equal(TamperingLimits.MaxDetailLength, withDetails.Members[2].Detail!.Length);

        var digestWithDetails = Inventory.From(FixedUtc, os, [withDetails]).Digest;
        var digestWithoutDetails = Inventory.From(FixedUtc, os, [withoutDetails]).Digest;
        Assert.Equal(digestWithoutDetails, digestWithDetails);
    }

    [Fact]
    public void InventoryDigest_MatchesExactBigEndianSha256Vector()
    {
        var id = MemberIdentity.Create("com.example.daemon").Value;
        var fp = Fingerprint.Of("payload"u8);
        var reading = SetReading.Of(
            WatchedSet.LaunchItems,
            [new WatchedMember(id, fp)],
            "persistence-scan",
            FixedUtc,
            "1 item");

        var inventory = Inventory.From(FixedUtc, MacOSVersion.Create("27.1").Value, [reading]);

        using var expectedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach (var set in Enum.GetValues<WatchedSet>().Order())
        {
            WriteInt32(expectedHash, (int)set);
            if (set == WatchedSet.LaunchItems)
            {
                WriteInt32(expectedHash, 1);
                var utf8 = Encoding.UTF8.GetBytes(id.Value);
                WriteInt32(expectedHash, utf8.Length);
                expectedHash.AppendData(utf8);
                expectedHash.AppendData(Convert.FromHexString(fp.Value));
            }
            else
            {
                WriteInt32(expectedHash, -1);
            }
        }

        var expectedDigest = Convert.ToHexStringLower(expectedHash.GetHashAndReset());
        Assert.Equal(expectedDigest, inventory.Digest.Value);
        Assert.Equal(Fingerprint.Create(expectedDigest).Value, inventory.Digest);

        // Canonical ordering makes inventory digest invariant to input member order
        var secondId = MemberIdentity.Create("com.example.alpha").Value;
        var secondFp = Fingerprint.Of("other-payload"u8);
        var readingAB = SetReading.Of(
            WatchedSet.LaunchItems,
            [new WatchedMember(secondId, secondFp), new WatchedMember(id, fp)],
            "persistence-scan",
            FixedUtc,
            "2 items");
        var readingBA = SetReading.Of(
            WatchedSet.LaunchItems,
            [new WatchedMember(id, fp), new WatchedMember(secondId, secondFp)],
            "persistence-scan",
            FixedUtc,
            "2 items");
        var invAB = Inventory.From(FixedUtc, MacOSVersion.Create("27.1").Value, [readingAB]);
        var invBA = Inventory.From(FixedUtc, MacOSVersion.Create("27.1").Value, [readingBA]);
        Assert.Equal(invAB.Digest, invBA.Digest);
    }

    [Fact]
    public void MachineBaselineId_CreatesUuidV7FromTimeProvider_AndRejectsEmptyGuid()
    {
        var clock = new FixedClock(FixedUtc);
        var earlier = MachineBaselineId.New(clock);
        var later = MachineBaselineId.New(new FixedClock(FixedUtc.AddMilliseconds(1)));

        Assert.NotEqual(Guid.Empty, earlier.Value);
        Assert.Equal(7, earlier.Value.Version);
        Assert.Equal(FixedUtc.ToUnixTimeMilliseconds(), Convert.ToInt64(earlier.Value.ToString("N")[..12], 16));
        Assert.NotEqual(earlier, MachineBaselineId.New(clock));
        Assert.True(earlier.CompareTo(later) < 0);
        Assert.Equal(earlier, MachineBaselineId.Create(earlier.Value).Value);

        var emptyBaselineId = MachineBaselineId.Create(Guid.Empty);
        Assert.True(emptyBaselineId.IsFailure);
        Assert.IsType<InvalidValueError>(emptyBaselineId.Error);

        var emptySetId = ApprovedSetId.Create(Guid.Empty);
        Assert.True(emptySetId.IsFailure);
        Assert.IsType<InvalidValueError>(emptySetId.Error);

        var emptyMemberId = ApprovedMemberId.Create(Guid.Empty);
        Assert.True(emptyMemberId.IsFailure);
        Assert.IsType<InvalidValueError>(emptyMemberId.Error);
    }

    [Fact]
    public void MachineBaseline_StoredFilteringApprovalErrorsAndAnchorDigest()
    {
        var validSetId = Guid.CreateVersion7(FixedUtc).ToString("D");
        var validMemberId = Guid.CreateVersion7(FixedUtc).ToString("D");
        var fp = Fingerprint.Of("member-facts"u8).Value;

        var malformedBaseline = MachineBaseline.Stored(
            [
                new StoredSet(validSetId, (long)WatchedSet.LaunchItems, FixedUtc, "operator", "27.1"),
                new StoredSet("not-a-guid", (long)WatchedSet.SystemProxy, FixedUtc, "operator", "27.1"),
            ],
            [
                new StoredMember(validMemberId, validSetId, "com.example.item", fp),
                new StoredMember(Guid.CreateVersion7(FixedUtc).ToString("D"), validSetId, "bad\nidentity", fp),
                new StoredMember(Guid.CreateVersion7(FixedUtc).ToString("D"), null, "orphan", fp),
            ]);

        var keptSet = Assert.Single(malformedBaseline.Sets);
        Assert.Single(keptSet.Members);
        Assert.Equal(3, malformedBaseline.NotUnderstood);

        // Seen-digest and typed failure approval checks
        var clock = new FixedClock(FixedUtc);
        var verifiedOn = VerifiedVersions.Of("27.0", "27.2");
        var runningOs = MacOSVersion.Create("27.1").Value;
        var unverifiedOs = MacOSVersion.Create("28.0").Value;
        var member = new WatchedMember(MemberIdentity.Create("com.example.item").Value, Fingerprint.Of("facts"u8));

        var allReadings = Enum.GetValues<WatchedSet>()
            .Select(set => SetReading.Of(set, set == WatchedSet.LaunchItems ? [member] : [], "src", FixedUtc, "ok").TakenOn(runningOs, verifiedOn))
            .ToList();
        var inventory = Inventory.From(FixedUtc, runningOs, allReadings);

        var wrongDigest = Fingerprint.Create(new string('0', 64)).Value;
        var rejected = MachineBaseline.Approve(inventory, wrongDigest, "local-operator", clock);
        Assert.True(rejected.IsFailure);
        var notAsSeenError = Assert.IsType<InventoryNotAsSeenError>(rejected.Error);
        Assert.Equal(ErrorCode.InventoryNotAsSeen, notAsSeenError.Code);

        var unreadInventory = Inventory.From(FixedUtc, runningOs, []);
        var nothingRead = MachineBaseline.Approve(unreadInventory, unreadInventory.Digest, "local-operator", clock);
        Assert.True(nothingRead.IsFailure);
        var nothingReadError = Assert.IsType<NothingReadToApproveError>(nothingRead.Error);
        Assert.Equal(ErrorCode.NothingReadToApprove, nothingReadError.Code);

        var blankApprover = MachineBaseline.Approve(inventory, inventory.Digest, "   ", clock);
        Assert.True(blankApprover.IsFailure);
        Assert.IsType<InvalidValueError>(blankApprover.Error);

        // Never-approved baseline marks read sets as NotApproved
        Assert.All(MachineBaseline.NeverApproved().Compare(inventory), c => Assert.Equal(SetState.NotApproved, c.State));

        // Successful approval returns (MachineBaseline, MachineBaselineApprovedEvent)
        var approved = MachineBaseline.Approve(inventory, inventory.Digest, "local-operator", clock);
        Assert.True(approved.IsSuccess);
        var (baseline, approvedEvent) = approved.Value;

        Assert.NotEqual(Guid.Empty, baseline.Id.Value);
        Assert.Equal(7, baseline.Id.Value.Version);
        Assert.Equal(8, baseline.Sets.Count);
        Assert.Equal(0, baseline.NotUnderstood);
        Assert.Equal(FixedUtc, baseline.ApprovedAt);

        var anchor1 = baseline.ComputeAnchorDigest();
        Assert.True(Fingerprint.IsDigest(anchor1.Value));
        Assert.Equal(baseline.Id, approvedEvent.BaselineId);
        Assert.Equal(anchor1, approvedEvent.Digest);
        Assert.Equal("local-operator", approvedEvent.ApprovedBy);
        Assert.Equal(FixedUtc, approvedEvent.OccurredAtUtc);

        var comparisons = baseline.Compare(inventory);
        Assert.All(comparisons, c => Assert.Equal(SetState.AsApproved, c.State));

        // Unverified readings never stand AsApproved; unread sets stay NotRead
        var unverifiedReadings = Enum.GetValues<WatchedSet>()
            .Select(set => SetReading.Of(set, set == WatchedSet.LaunchItems ? [member] : [], "src", FixedUtc, "ok").TakenOn(unverifiedOs, verifiedOn))
            .ToList();
        var unverifiedInventory = Inventory.From(FixedUtc, unverifiedOs, unverifiedReadings);
        Assert.All(baseline.Compare(unverifiedInventory), c => Assert.Equal(SetState.Unverified, c.State));
        Assert.All(baseline.Compare(unreadInventory), c => Assert.Equal(SetState.NotRead, c.State));

        // Drift changes comparison and anchor digest on re-approval
        var driftedMember = new WatchedMember(MemberIdentity.Create("com.example.item").Value, Fingerprint.Of("tampered"u8));
        var driftedReadings = allReadings
            .Select(r => r.Set == WatchedSet.LaunchItems
                ? SetReading.Of(WatchedSet.LaunchItems, [driftedMember], "src", FixedUtc, "changed").TakenOn(runningOs, verifiedOn)
                : r)
            .ToList();
        var driftedInventory = Inventory.From(FixedUtc, runningOs, driftedReadings);
        var driftedComparison = baseline.Compare(driftedInventory).Single(c => c.Reading.Set == WatchedSet.LaunchItems);
        Assert.Equal(SetState.Changed, driftedComparison.State);
        var onlyChange = Assert.Single(driftedComparison.Changes);
        Assert.Equal(MemberChangeKind.Changed, onlyChange.Kind);

        var laterUtc = FixedUtc.AddSeconds(1);
        var reapproved = MachineBaseline.Approve(
            driftedInventory,
            driftedInventory.Digest,
            "local-operator",
            new FixedClock(laterUtc),
            baseline);
        Assert.True(reapproved.IsSuccess);
        var (updatedBaseline, reapprovedEvent) = reapproved.Value;

        Assert.NotEqual(baseline.Id, updatedBaseline.Id);
        Assert.NotEqual(anchor1, updatedBaseline.ComputeAnchorDigest());
        Assert.Equal(updatedBaseline.ComputeAnchorDigest(), reapprovedEvent.Digest);
        Assert.Equal(laterUtc, reapprovedEvent.OccurredAtUtc);

        // Rehydrate enforces non-empty baseline identity and preserves anchor digest
        var invalidRehydrate = MachineBaseline.Rehydrate(default, baseline.Sets);
        Assert.True(invalidRehydrate.IsFailure);
        Assert.IsType<InvalidBaselineError>(invalidRehydrate.Error);

        var validRehydrate = MachineBaseline.Rehydrate(baseline.Id, baseline.Sets);
        Assert.True(validRehydrate.IsSuccess);
        Assert.Equal(anchor1, validRehydrate.Value.ComputeAnchorDigest());

        // M5: anchor digest matches Inventory.Digest deterministically without random UUIDs,
        // and partial re-approval refuses when any previously approved set is NotRead.
        Assert.Equal(inventory.Digest, anchor1);
        Assert.Equal(driftedInventory.Digest, updatedBaseline.ComputeAnchorDigest());
        var partialReadings = allReadings
            .Select(r => r.Set == WatchedSet.LaunchItems
                ? SetReading.NotRead(WatchedSet.LaunchItems, NotReadReason.Refused, "src", FixedUtc, "refused")
                : r)
            .ToList();
        var partialInventory = Inventory.From(FixedUtc, runningOs, partialReadings);
        var partialReapproval = MachineBaseline.Approve(
            partialInventory, partialInventory.Digest, "local-operator", clock, baseline);
        Assert.True(partialReapproval.IsFailure);
        Assert.IsType<ConflictError>(partialReapproval.Error);
    }

    private static MachinePosture BuildAllReadings(
        MacOSVersion? runningOn,
        VerifiedVersions verifiedOn,
        bool exposeSwitches)
    {
        var readings = new List<PostureReading>(ProtectionFacts.All.Count);
        foreach (var facts in ProtectionFacts.All)
        {
            PostureReading reading = facts.Protection switch
            {
                Protection.MalwareDefinitions or Protection.MalwareRemover => PostureReading.Versioned(
                    facts.Protection,
                    DataVersion.Create("5300").Value,
                    "xprotect",
                    FixedUtc,
                    "ok"),
                Protection.Administrators => PostureReading.OfMembers(
                    facts.Protection,
                    [AccountName.Create("admin").Value],
                    "directory-service",
                    FixedUtc,
                    "1 admin"),
                _ => PostureReading.Switched(
                    facts.Protection,
                    on: exposeSwitches
                        ? facts.Sense == ProtectionSense.OnExposes
                        : facts.Sense == ProtectionSense.OnProtects,
                    "probe",
                    FixedUtc,
                    exposeSwitches ? "exposed" : "protected"),
            };

            readings.Add(reading.TakenOn(runningOn, verifiedOn));
        }

        return MachinePosture.From(FixedUtc, readings);
    }

    private static void WriteInt32(IncrementalHash digest, int value)
    {
        Span<byte> buffer = stackalloc byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(buffer, value);
        digest.AppendData(buffer);
    }

    private sealed class FixedClock(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
}
