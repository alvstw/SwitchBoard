using SwitchBoard.Machine.Contracts.Posture;
using SwitchBoard.Machine.Domain.Posture;
using SwitchBoard.Machine.Internal.Posture;
using SwitchBoard.Machine.MacOS.Posture;
using static SwitchBoard.Machine.MacOS.Tests.Posture.ReadingAssert;

namespace SwitchBoard.Machine.MacOS.Tests.Posture;

/// <summary>The three sources that are one call into the kernel each, with the kernel's answer written by the test.</summary>
public sealed class KernelSourcesTests
{
    // ---- system integrity protection --------------------------------------------------------------------------

    [Fact]
    public void System_integrity_protection_is_on_when_nothing_of_it_is_switched_off()
    {
        var source = new SystemIntegritySource(() => new SystemAnswer<uint>(0, 0));

        var reading = Assert.Single(source.Read(At));

        Assert.Equal(Protection.SystemIntegrityProtection, reading.Protection);
        IsOn(reading, "Every part of it is enforced.");
        Assert.Equal("csr_get_active_config", reading.Source);
        Assert.Equal(ReadingStanding.Protected, StandsWhenVerified(reading));
    }

    // SECURITY INVARIANT: what a source answers is unverified until whoever asked takes it with the version of
    // macOS that is running. A source cannot say of its own reading that it is verified, so a reading that
    // nobody took never stands protected, whatever it says.
    [Fact]
    public void What_a_source_answers_is_unverified_until_it_is_taken_with_the_version_it_was_read_on()
    {
        var readings = new[]
        {
            Assert.Single(new SystemIntegritySource(() => new SystemAnswer<uint>(0, 0)).Read(At)),
            Assert.Single(new SealedVolumeSource(() => new SystemAnswer<RootMount>(new RootMount(SealedVolumeSource.ReadOnly | SealedVolumeSource.Snapshot), 0)).Read(At)),
            Assert.Single(new GatekeeperSource((_, _) => new SystemAnswer<byte[]>([1, 0, 0, 0], 0)).Read(At)),
        };

        Assert.All(readings, reading =>
        {
            Assert.Equal(ReadingState.On, reading.State);
            Assert.False(reading.Verified);
            Assert.Equal(ReadingStanding.Unverified, reading.Standing);
            Assert.Equal(ReadingStanding.Protected, StandsWhenVerified(reading));
        });
    }

    // One part switched off is off: that part is the one whoever switched it off wanted out of the way.
    [Theory]
    [InlineData(0x0000007Fu, "Parts of it are switched off: its configuration is 0x0000007F.")]
    [InlineData(0x00000002u, "Parts of it are switched off: its configuration is 0x00000002.")]
    [InlineData(0x00000800u, "Parts of it are switched off: its configuration is 0x00000800.")]
    [InlineData(0x80000000u, "Parts of it are switched off: its configuration is 0x80000000.")]
    public void System_integrity_protection_is_off_when_any_part_of_it_is_switched_off(uint configuration, string detail)
    {
        var reading = Assert.Single(new SystemIntegritySource(() => new SystemAnswer<uint>(configuration, 0)).Read(At));

        IsOff(reading, detail);
        Assert.Equal(ReadingStanding.Exposed, reading.Standing);
    }

    // SECURITY INVARIANT: a call that fails is not read. Whatever was in the answer is not looked at: a
    // configuration of zero beside an error is not "on".
    [Theory]
    [InlineData(1, NotReadReason.Refused)]
    [InlineData(13, NotReadReason.Refused)]
    [InlineData(2, NotReadReason.NotThere)]
    [InlineData(78, NotReadReason.Failed)]
    [InlineData(-1, NotReadReason.Failed)]
    public void A_call_that_fails_is_not_read_whatever_it_left_as_its_answer(int error, NotReadReason why)
    {
        IsNotRead(Assert.Single(new SystemIntegritySource(() => new SystemAnswer<uint>(0, error)).Read(At)), why);
        IsNotRead(Assert.Single(new SealedVolumeSource(() => new SystemAnswer<RootMount>(new RootMount(SealedVolumeSource.ReadOnly | SealedVolumeSource.Snapshot), error)).Read(At)), why);
        IsNotRead(Assert.Single(new GatekeeperSource((_, _) => new SystemAnswer<byte[]>([1, 0, 0, 0], error)).Read(At)), why);
    }

    [Fact]
    public void A_refusal_is_said_in_words_that_name_nothing_of_this_Mac()
    {
        var refused = Assert.Single(new SystemIntegritySource(() => new SystemAnswer<uint>(0, 1)).Read(At));
        var failed = Assert.Single(new SystemIntegritySource(() => new SystemAnswer<uint>(0, 78)).Read(At));

        Assert.Equal("macOS refused the account SwitchBoard runs as.", refused.Detail);
        Assert.Equal("The call failed (error 78).", failed.Detail);
    }

    // ---- the sealed system volume -----------------------------------------------------------------------------

    [Theory]
    [InlineData(0x40004001u)]
    [InlineData(0x40000001u)]
    [InlineData(0x4810D001u)]
    public void The_system_volume_is_sealed_when_it_is_mounted_read_only_from_a_snapshot(uint flags)
    {
        var reading = Assert.Single(new SealedVolumeSource(() => new SystemAnswer<RootMount>(new RootMount(flags), 0)).Read(At));

        Assert.Equal(Protection.SealedSystemVolume, reading.Protection);
        IsOn(reading, "The system is mounted read-only from a snapshot of its volume.");
        Assert.Equal("statfs(\"/\")", reading.Source);
    }

    // Both, and not either: a snapshot that can be written is not sealed, and neither is a read-only volume that
    // is no snapshot.
    [Theory]
    [InlineData(0x00004000u, "The system is not mounted read-only from a snapshot: its mount flags are 0x00004000.")]
    [InlineData(0x00004001u, "The system is not mounted read-only from a snapshot: its mount flags are 0x00004001.")]
    [InlineData(0x40004000u, "The system is not mounted read-only from a snapshot: its mount flags are 0x40004000.")]
    [InlineData(0x00000000u, "The system is not mounted read-only from a snapshot: its mount flags are 0x00000000.")]
    public void The_system_volume_is_not_sealed_without_both(uint flags, string detail)
    {
        var reading = Assert.Single(new SealedVolumeSource(() => new SystemAnswer<RootMount>(new RootMount(flags), 0)).Read(At));

        IsOff(reading, detail);
        Assert.Equal(ReadingStanding.Exposed, reading.Standing);
    }

    [Fact]
    public void The_flags_are_the_ones_the_systems_header_names()
    {
        Assert.Equal(0x00000001u, SealedVolumeSource.ReadOnly);
        Assert.Equal(0x40000000u, SealedVolumeSource.Snapshot);
    }

    // ---- Gatekeeper -------------------------------------------------------------------------------------------

    [Fact]
    public void Gatekeeper_is_asked_by_its_name_for_four_bytes_and_is_on_at_one_and_off_at_zero()
    {
        var asked = new List<(string Name, int Most)>();
        SystemAnswer<byte[]> Answering(byte value, string name, int most)
        {
            asked.Add((name, most));
            return new SystemAnswer<byte[]>([value, 0, 0, 0], 0);
        }

        var on = Assert.Single(new GatekeeperSource((name, most) => Answering(1, name, most)).Read(At));
        var off = Assert.Single(new GatekeeperSource((name, most) => Answering(0, name, most)).Read(At));

        IsOn(on, "A program is checked before it is first run.");
        IsOff(off, "A program is run without being checked first.");
        Assert.Equal(ReadingStanding.Exposed, off.Standing);
        Assert.Equal("sysctl security.mac.asp.policy.gatekeeper_enabled", on.Source);
        Assert.All(asked, question => Assert.Equal(("security.mac.asp.policy.gatekeeper_enabled", 4), question));
    }

    // The name is not a documented one. An answer that is not what it was when this was verified is not read:
    // it is not taken for "on" because it is not zero.
    [Theory]
    [InlineData(new byte[] { 2, 0, 0, 0 }, "The kernel answered 2, which is neither 0 nor 1.")]
    [InlineData(new byte[] { 255, 255, 255, 255 }, "The kernel answered -1, which is neither 0 nor 1.")]
    [InlineData(new byte[] { 0, 1, 0, 0 }, "The kernel answered 256, which is neither 0 nor 1.")]
    [InlineData(new byte[] { 1 }, "The kernel answered with 1 bytes, and not the number it was when this was verified.")]
    [InlineData(new byte[] { }, "The kernel answered with 0 bytes, and not the number it was when this was verified.")]
    [InlineData(new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 }, "The kernel answered with 8 bytes, and not the number it was when this was verified.")]
    public void An_answer_about_Gatekeeper_that_is_neither_zero_nor_one_is_not_read(byte[] answer, string detail)
    {
        var reading = Assert.Single(new GatekeeperSource((_, _) => new SystemAnswer<byte[]>(answer, 0)).Read(At));

        IsNotRead(reading, NotReadReason.NotUnderstood, detail);
    }

    [Fact]
    public void A_Mac_that_has_no_such_value_to_ask_is_not_read()
    {
        var reading = Assert.Single(new GatekeeperSource((_, _) => new SystemAnswer<byte[]>([], MacSystem.NoSuchEntry)).Read(At));

        IsNotRead(reading, NotReadReason.NotThere, "This version of macOS has nothing of that name to ask.");
    }

    // ---- a macOS that does not have the call ------------------------------------------------------------------

    public static TheoryData<Exception> NotThere =>
    [
        new EntryPointNotFoundException("Unable to find an entry point named 'made_up_call' in shared library '/usr/lib/libSystem.B.dylib'."),
        new DllNotFoundException("Unable to load shared library '/usr/lib/libMadeUp.dylib' or one of its dependencies."),
    ];

    // SECURITY INVARIANT: a source is asked on every version of macOS, and on one nobody verified a call it reads
    // by may be gone, or the library it is in. That is not read, with the reason, as anything else that cannot
    // be read: it is not an exception that reaches whoever asked, and nothing is guessed in its place.
    [Theory]
    [MemberData(nameof(NotThere))]
    public void A_macOS_that_does_not_have_the_call_or_its_library_is_not_read(Exception notThere)
    {
        const string said = "This version of macOS does not have a call, or the library of one, that it is read by.";

        IsNotRead(Assert.Single(new SystemIntegritySource(() => throw notThere).Read(At)), NotReadReason.NotThere, said);
        IsNotRead(Assert.Single(new SealedVolumeSource(() => throw notThere).Read(At)), NotReadReason.NotThere, said);
        IsNotRead(Assert.Single(new GatekeeperSource((_, _) => throw notThere).Read(At)), NotReadReason.NotThere, said);
    }

    // Whatever else a call throws is a defect, and is left to whoever asked to say so: it is not dressed up as
    // something this Mac said.
    [Fact]
    public void What_else_a_call_throws_is_not_taken_for_a_call_that_is_not_there()
    {
        Assert.Throws<InvalidOperationException>(() => new SystemIntegritySource(() => throw new InvalidOperationException("A defect.")).Read(At));
    }

    // ---- what each says of itself, and the real calls ---------------------------------------------------------

    [Fact]
    public void Each_says_what_it_answers_for_and_which_versions_it_was_verified_on()
    {
        var integrity = new SystemIntegritySource(MacSystem.IntegrityConfiguration);
        var volume = new SealedVolumeSource(MacSystem.RootMount);
        var gatekeeper = new GatekeeperSource(MacSystem.KernelValue);

        Assert.Equal(Protection.SystemIntegrityProtection, Assert.Single(integrity.Answers).Protection);
        Assert.Equal(Protection.SealedSystemVolume, Assert.Single(volume.Answers).Protection);
        Assert.Equal(Protection.Gatekeeper, Assert.Single(gatekeeper.Answers).Protection);
        Assert.All(new VerifiedVersions[] { integrity.VerifiedOn, volume.VerifiedOn, gatekeeper.VerifiedOn }, versions => Assert.Equal("macOS 27.0.1", versions.ToString()));
    }

    // The real calls, on the Mac the tests run on, asked as the module asks them: each once, whichever macOS this
    // is. On a version they are verified on each answers: a call into the kernel that was verified there and
    // does not answer is not this Mac's business, it is a layout or a name that is no longer right. On any other
    // version what they answer is unverified, and whether they could read is that macOS's business.
    [Fact]
    public async Task The_real_calls_are_asked_once_and_on_a_version_they_are_verified_on_they_answer()
    {
        var calls = new int[3];
        IProtectionSource[] sources =
        [
            new SystemIntegritySource(() => Counted(ref calls[0], MacSystem.IntegrityConfiguration())),
            new SealedVolumeSource(() => Counted(ref calls[1], MacSystem.RootMount())),
            new GatekeeperSource((name, most) => Counted(ref calls[2], MacSystem.KernelValue(name, most))),
        ];

        var readings = await RealSources.AskAsync(sources);

        Assert.All(sources.Zip(calls, readings), asked =>
        {
            var (source, called, reading) = asked;
            var verified = RealSources.IsVerifiedHere(source);
            Assert.Equal(1, called);
            Assert.Equal(verified, reading.Verified);
            Assert.True(
                !verified || reading.State is ReadingState.On or ReadingState.Off,
                $"{reading.Protection} was not read on a version of macOS its source is verified on.");
        });
    }

    // SECURITY INVARIANT: the flags are read from where sys/mount.h puts them in what the kernel answers. They
    // are held to what the kernel says of the same volume when it is asked another way, as one of the volume's
    // attributes: read from the wrong place, the two do not agree. What the flags are is not said in a failure.
    [AsksTheRealCallFact(typeof(SealedVolumeSource))]
    public void The_mount_flags_the_real_call_reads_are_the_ones_the_kernel_gives_when_asked_another_way()
    {
        var read = RealSources.WithinTheDeadline(MacSystem.RootMount);
        var asAnAttribute = RealSources.WithinTheDeadline(() => AnotherWayOfAsking.MountFlags("/"));

        Assert.False(read.Failed, "The call did not answer on a version of macOS it is verified on.");
        Assert.False(asAnAttribute.Failed, "Asked another way, the kernel did not answer.");
        Assert.True(
            (read.Value.Flags & AnotherWayOfAsking.FlagsThatAreShown) == (asAnAttribute.Value & AnotherWayOfAsking.FlagsThatAreShown),
            "The mount flags read from the kernel's answer are not the ones it gives when asked another way: they are read from the wrong place.");
        Assert.True((read.Value.Flags & AnotherWayOfAsking.RootVolume) != 0, "What was read as the mount flags of \"/\" does not say it is the volume the system started from.");
    }

    private static T Counted<T>(ref int calls, T answer)
    {
        Interlocked.Increment(ref calls);
        return answer;
    }
}
