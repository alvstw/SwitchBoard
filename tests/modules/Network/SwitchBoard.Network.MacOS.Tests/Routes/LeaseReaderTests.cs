using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.MacOS.Routes;
using static SwitchBoard.Network.MacOS.Tests.Routes.RouteMessages;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// The reading of the lease, with a test answering in place of the system's configuration: what each answer
/// comes to, and that whatever is handed over is released on every path.
/// </summary>
public sealed class LeaseReaderTests
{
    private static readonly byte[] OneRoute = [24, 203, 0, 113, 192, 168, 20, 1];

    private static (Observed<Lease> Read, FakeLeaseCalls Calls) Read(FakeLeaseCalls calls, FakeStore? store = null)
    {
        store ??= new FakeStore();
        var service = new PrimaryService(store);
        var reader = new LeaseReader(calls, service);
        var read = reader.Read();

        // SECURITY INVARIANT: what the system's library hands over is released on every path: after a reading,
        // whatever it came to, nothing is held, nothing was released twice, and nothing borrowed was released.
        Assert.Equal(0, reader.Outstanding);
        Assert.Equal(calls.Copied, calls.Released);
        Assert.All(calls.Released, reference => Assert.Equal(FakeLeaseCalls.Lease, reference));
        Assert.Equal(0, service.Outstanding);
        Assert.Equal(store.Copied.Order(), store.Released.Order());

        // A lease that is handed over is the answer: the system's configuration is asked nothing more.
        Assert.True(!calls.HandsOver || store.Asked.Count == 0, "The system's configuration was asked though a lease was handed over.");
        return (read, calls);
    }

    private static Observed<Lease> NothingHandedOver(FakeStore store) => Read(new FakeLeaseCalls { HandsOver = false }, store).Read;

    private static Lease Lease(Observed<Lease> read)
    {
        Assert.True(read.TryGet(out var lease), $"The lease was not read: {read.Because}");
        return lease;
    }

    [Fact]
    public void A_lease_that_carries_classless_static_routes_is_read_with_them()
    {
        var (read, calls) = Read(new FakeLeaseCalls { Options = { [121] = OneRoute } });

        var lease = Lease(read);
        Assert.True(lease.Held);
        var option = Assert.Single(lease.ClasslessRoutes);
        Assert.Equal((121, true, false), (option.Code, option.Understood, option.CutShort));
        Assert.Equal([new PushedRoute(Range("203.0.113.0/24"), Host4Or6("192.168.20.1"))], option.Routes);
        Assert.Equal([121, 249], calls.Asked);
    }

    [Fact]
    public void Both_options_are_read_and_a_lease_without_either_carries_none()
    {
        var both = Lease(Read(new FakeLeaseCalls { Options = { [121] = OneRoute, [249] = [0, 192, 168, 20, 254] } }).Read);
        var neither = Lease(Read(new FakeLeaseCalls { Options = { [1] = [255, 255, 255, 0], [3] = [192, 168, 20, 1] } }).Read);

        Assert.Equal([121, 249], both.ClasslessRoutes.Select(option => option.Code));
        Assert.Equal(Range("0.0.0.0/0"), both.ClasslessRoutes[1].Routes[0].Destination);
        Assert.True(neither.Held);
        Assert.Empty(neither.ClasslessRoutes);
    }

    // An option that is there and cannot be understood is still there: that the lease carries it is what counts.
    [Fact]
    public void An_option_that_cannot_be_understood_is_still_carried()
    {
        var lease = Lease(Read(new FakeLeaseCalls { Options = { [121] = [24, 203, 0] } }).Read);

        var option = Assert.Single(lease.ClasslessRoutes);
        Assert.Equal((121, false), (option.Code, option.Understood));
        Assert.Empty(option.Routes);
    }

    // SECURITY INVARIANT: only "there is no lease" is taken for no lease, and it is taken from the system's
    // configuration itself: asked for the very entry a lease is kept in, it says there is none. The call that
    // reads a lease hands nothing over for more than one reason, and why is a status the library keeps for each
    // thread, which an earlier call may have left there: so that status is never asked, and nothing is made of
    // it.
    [Fact]
    public void A_link_without_a_lease_has_none_only_when_the_systems_configuration_itself_says_so()
    {
        var noLeaseKept = new FakeStore { EntryFailsWith = { [StoreEntity.Dhcp] = PrimaryService.NoSuchKey } };
        var noEntryForIPv4 = new FakeStore { GlobalFailsWith = PrimaryService.NoSuchKey };
        var noPrimaryService = new FakeStore { NamesAService = false };

        Assert.All(new[] { noLeaseKept, noEntryForIPv4, noPrimaryService }, store =>
        {
            Assert.Same(Domain.Connectivity.Lease.None, Lease(NothingHandedOver(store)));
            Assert.Equal(0, store.CharactersCopied);
        });
        Assert.False(Domain.Connectivity.Lease.None.Held);

        // The entry asked for is the service's lease, and no other.
        Assert.Equal(["IPv4 as a whole", "Dhcp"], noLeaseKept.Asked);
        Assert.Equal(["IPv4 as a whole"], noEntryForIPv4.Asked);
    }

    // The case a status left by an earlier call would get wrong: the call that reads a lease hands nothing over,
    // and the system's configuration does hold a lease for the primary service. That is a lease that could not
    // be read, and never "there is no lease", whatever any status says.
    [Fact]
    public void A_lease_that_is_kept_and_was_not_handed_over_was_not_read_and_is_never_no_lease()
    {
        var kept = NothingHandedOver(new FakeStore());

        Assert.False(kept.IsRead);
        Assert.Equal(
            (RouteNotToldReason.Failed, "The system's configuration holds a lease for the primary service, and the call that reads a lease handed none over."),
            (kept.Why, kept.Because));

        // Nothing of the lease's calls can ask for that status: there is no such call to make.
        Assert.DoesNotContain(typeof(ILeaseCalls).GetMethods(), call => call.ReturnType == typeof(int));
    }

    [Fact]
    public void A_question_about_the_lease_that_is_refused_or_fails_is_a_lease_that_was_not_read()
    {
        var refused = NothingHandedOver(new FakeStore { GlobalFailsWith = PrimaryService.AccessRefused });
        var refusedLater = NothingHandedOver(new FakeStore { EntryFailsWith = { [StoreEntity.Dhcp] = PrimaryService.AccessRefused } });
        Assert.All(new[] { refused, refusedLater }, read =>
            Assert.Equal((RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."), (read.Why, read.Because)));

        Assert.All(new[] { 0, 1001, 1002, 2001, 2002, -1, 1005 }, status =>
        {
            var because = $"The system's configuration handed nothing over (status {status}).";
            var failed = NothingHandedOver(new FakeStore { GlobalFailsWith = status });
            var failedLater = NothingHandedOver(new FakeStore { EntryFailsWith = { [StoreEntity.Dhcp] = status } });

            Assert.Equal((RouteNotToldReason.Failed, because), (failed.Why, failed.Because));
            Assert.Equal((RouteNotToldReason.Failed, because), (failedLater.Why, failedLater.Because));
        });

        var noDictionary = NothingHandedOver(new FakeStore { NotADictionary = { StoreEntity.Dhcp } });
        var noText = NothingHandedOver(new FakeStore { ServiceIsText = false });
        Assert.Equal(RouteNotToldReason.NotUnderstood, noDictionary.Why);
        Assert.Equal(RouteNotToldReason.NotUnderstood, noText.Why);
    }

    [Fact]
    public void What_is_handed_over_and_is_no_dictionary_or_an_option_that_is_no_data_is_not_understood()
    {
        var noDictionary = Read(new FakeLeaseCalls { LeaseIsDictionary = false, Options = { [121] = OneRoute } });
        var noData = Read(new FakeLeaseCalls { Options = { [121] = OneRoute }, NotData = { 121 } });
        var secondNoData = Read(new FakeLeaseCalls { Options = { [121] = OneRoute, [249] = OneRoute }, NotData = { 249 } });

        Assert.Equal((RouteNotToldReason.NotUnderstood, "What the system's configuration handed over as the lease is not a dictionary."), (noDictionary.Read.Why, noDictionary.Read.Because));
        Assert.Empty(noDictionary.Calls.Asked);
        Assert.Equal((RouteNotToldReason.NotUnderstood, "Option 121 of the lease is not data."), (noData.Read.Why, noData.Read.Because));
        Assert.Equal((RouteNotToldReason.NotUnderstood, "Option 249 of the lease is not data."), (secondNoData.Read.Why, secondNoData.Read.Because));
        Assert.Equal(0, noData.Calls.BytesCopied);
    }

    // SECURITY INVARIANT: the length of an option is checked before anything is made to hold that many bytes.
    // One beyond the bound, and one whose length is no length, is not read and nothing of it is copied.
    [Fact]
    public void An_option_longer_than_is_read_is_not_read_and_nothing_of_it_is_copied()
    {
        Assert.Equal(2048, LeaseReader.MostOptionBytes);
        var atTheBound = Read(new FakeLeaseCalls { Options = { [121] = [.. Enumerable.Repeat<byte[]>([0, 192, 168, 20, 1], 409).SelectMany(bytes => bytes), 0, 0, 0] } });
        Assert.Equal(2048, atTheBound.Calls.BytesCopied);
        Assert.True(atTheBound.Read.IsRead);

        Assert.All(new nint[] { LeaseReader.MostOptionBytes + 1, int.MaxValue, nint.MaxValue, -1, nint.MinValue }, length =>
        {
            var (read, calls) = Read(new FakeLeaseCalls { Options = { [121] = OneRoute }, SaysItsLengthIs = length });

            Assert.Equal((RouteNotToldReason.TooMuch, "Option 121 of the lease is longer than the 2048 bytes that are read."), (read.Why, read.Because));
            Assert.Equal(0, calls.BytesCopied);
        });
    }

    // A call that throws is a defect, and still leaves nothing held.
    [Theory]
    [InlineData("IsDictionary")]
    [InlineData("OptionData")]
    [InlineData("IsData")]
    [InlineData("DataLength")]
    [InlineData("CopyBytes")]
    public void A_call_that_fails_in_the_middle_leaves_nothing_held(string failing)
    {
        var calls = new FakeLeaseCalls { Options = { [121] = OneRoute }, Failing = failing };
        var reader = new LeaseReader(calls, new PrimaryService(new FakeStore()));

        Assert.Throws<InvalidOperationException>(() => reader.Read());

        Assert.Equal(0, reader.Outstanding);
        Assert.Equal([FakeLeaseCalls.Lease], calls.Released);
    }

    // The same when the lease was not handed over and a call to the system's configuration throws.
    [Theory]
    [InlineData("CopyGlobal")]
    [InlineData("IsDictionary")]
    [InlineData("ValueOf")]
    [InlineData("IsText")]
    [InlineData("CopyOfService")]
    public void A_call_to_the_systems_configuration_that_fails_leaves_nothing_held(string failing)
    {
        var store = new FakeStore { Failing = failing };
        var service = new PrimaryService(store);
        var reader = new LeaseReader(new FakeLeaseCalls { HandsOver = false }, service);

        Assert.Throws<InvalidOperationException>(() => reader.Read());

        Assert.Equal(0, reader.Outstanding);
        Assert.Equal(0, service.Outstanding);
        Assert.Equal(store.Copied.Order(), store.Released.Order());
    }

    // Reading again and again holds nothing between two readings.
    [Fact]
    public void Between_two_readings_nothing_is_held()
    {
        var calls = new FakeLeaseCalls { Options = { [121] = OneRoute } };
        var reader = new LeaseReader(calls, new PrimaryService(new FakeStore()));

        for (var reading = 0; reading < 200; reading++)
        {
            calls.NotData.Clear();
            if (reading % 3 == 1)
            {
                calls.NotData.Add(121);
            }

            calls.LeaseIsDictionary = reading % 5 != 2;
            _ = reader.Read();
            Assert.Equal(0, reader.Outstanding);
        }

        Assert.Equal(200, calls.Copied.Count);
        Assert.Equal(calls.Copied, calls.Released);
    }

    /// <summary>Answers in place of the system's configuration, and keeps count of what it handed over and got back.</summary>
    internal sealed class FakeLeaseCalls : ILeaseCalls
    {
        public const nint Lease = 0x1000;

        private const nint OptionBase = 0x2000;

        public bool HandsOver { get; init; } = true;

        public bool LeaseIsDictionary { get; set; } = true;

        public Dictionary<byte, byte[]> Options { get; } = [];

        public HashSet<byte> NotData { get; } = [];

        /// <summary>What an option's data says its length is, when a test has it lie.</summary>
        public nint? SaysItsLengthIs { get; init; }

        /// <summary>The call that throws, when a test has one fail.</summary>
        public string? Failing { get; init; }

        /// <summary>What it throws: a defect, unless a test says what else, as a call that macOS no longer has.</summary>
        public Func<string, Exception> FailsWith { get; init; } = call => new InvalidOperationException($"A defect in {call}.");

        public List<nint> Copied { get; } = [];

        public List<nint> Released { get; } = [];

        public List<byte> Asked { get; } = [];

        public int BytesCopied { get; private set; }

        public nint CopyLease()
        {
            Fail(nameof(CopyLease));
            if (!HandsOver)
            {
                return 0;
            }

            Copied.Add(Lease);
            return Lease;
        }

        public bool IsDictionary(nint reference)
        {
            Fail(nameof(IsDictionary));
            Assert.Equal(Lease, reference);
            return LeaseIsDictionary;
        }

        public nint OptionData(nint lease, byte code)
        {
            Fail(nameof(OptionData));
            Assert.Equal(Lease, lease);
            Asked.Add(code);
            return Options.ContainsKey(code) ? OptionBase + code : 0;
        }

        public bool IsData(nint reference)
        {
            Fail(nameof(IsData));
            return !NotData.Contains((byte)(reference - OptionBase));
        }

        public nint DataLength(nint data)
        {
            Fail(nameof(DataLength));
            return SaysItsLengthIs ?? Options[(byte)(data - OptionBase)].Length;
        }

        public void CopyBytes(nint data, Span<byte> into)
        {
            Fail(nameof(CopyBytes));
            var bytes = Options[(byte)(data - OptionBase)];

            // The room given is never more than the data's length: the real call fails outright beyond it.
            Assert.True(into.Length <= bytes.Length, "More bytes were asked for than the data has.");
            bytes.AsSpan(0, into.Length).CopyTo(into);
            BytesCopied += into.Length;
        }

        public void Release(nint reference) => Released.Add(reference);

        private void Fail(string call)
        {
            if (Failing == call)
            {
                throw FailsWith(call);
            }
        }
    }
}
