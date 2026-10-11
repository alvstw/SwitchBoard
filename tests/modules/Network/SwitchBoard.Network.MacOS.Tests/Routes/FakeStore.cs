using SwitchBoard.Network.MacOS.Routes;

namespace SwitchBoard.Network.MacOS.Tests.Routes;

/// <summary>
/// Answers in place of the system's configuration, and keeps count of what it handed over and got back. Left
/// alone it is a Mac whose primary service has a lease and a router the system resolved.
/// </summary>
internal sealed class FakeStore : IDynamicStoreCalls
{
    public const nint Global = 0x5000;
    public const nint Service = 0x5100;
    public const nint Ipv4Entry = 0x6000;
    public const nint DhcpEntry = 0x7000;

    private const nint ValueBase = 0x8000;

    /// <summary>The status copying the entry for IPv4 as a whole fails with. Null when it is handed over.</summary>
    public int? GlobalFailsWith { get; init; }

    public bool GlobalIsDictionary { get; set; } = true;

    /// <summary>Whether the entry for IPv4 as a whole names a primary service.</summary>
    public bool NamesAService { get; init; } = true;

    public bool ServiceIsText { get; init; } = true;

    /// <summary>The status copying an entry of the service fails with, for each entry that is not handed over.</summary>
    public Dictionary<StoreEntity, int> EntryFailsWith { get; } = [];

    public HashSet<StoreEntity> NotADictionary { get; } = [];

    /// <summary>What the service's entry for IPv4 holds as text.</summary>
    public Dictionary<StoreKey, string> Texts { get; } = new()
    {
        [StoreKey.ResolvedHardwareAddress] = "02:11:22:33:44:01",
        [StoreKey.ResolvedAddress] = "192.168.20.1",
        [StoreKey.InterfaceName] = "en0",
    };

    /// <summary>The values that are there and are not text.</summary>
    public HashSet<StoreKey> NotText { get; } = [];

    /// <summary>What a text says its length is, when a test has it lie.</summary>
    public Dictionary<StoreKey, nint> SaysItsLengthIs { get; } = [];

    /// <summary>The call that throws, when a test has one fail.</summary>
    public string? Failing { get; init; }

    /// <summary>What it throws: a defect, unless a test says what else, as a call that macOS no longer has.</summary>
    public Func<string, Exception> FailsWith { get; init; } = call => new InvalidOperationException($"A defect in {call}.");

    public List<nint> Copied { get; } = [];

    public List<nint> Released { get; } = [];

    /// <summary>Which entries were asked for, in order.</summary>
    public List<string> Asked { get; } = [];

    public int CharactersCopied { get; private set; }

    public StoreCopy CopyGlobal()
    {
        Fail(nameof(CopyGlobal));
        Asked.Add("IPv4 as a whole");
        return GlobalFailsWith is { } status ? new StoreCopy(0, status) : HandOver(Global);
    }

    public StoreCopy CopyOfService(nint service, StoreEntity entity)
    {
        Fail(nameof(CopyOfService));

        // The service is named by what the entry for IPv4 as a whole holds, while that entry is still held.
        Assert.Equal(Service, service);
        Held(Global);
        Asked.Add(entity.ToString());
        return EntryFailsWith.TryGetValue(entity, out var status) ? new StoreCopy(0, status) : HandOver(entity == StoreEntity.IPv4 ? Ipv4Entry : DhcpEntry);
    }

    public bool IsDictionary(nint reference)
    {
        Fail(nameof(IsDictionary));
        Held(reference);
        return reference switch
        {
            Global => GlobalIsDictionary,
            Ipv4Entry => !NotADictionary.Contains(StoreEntity.IPv4),
            DhcpEntry => !NotADictionary.Contains(StoreEntity.Dhcp),
            _ => false,
        };
    }

    public nint ValueOf(nint dictionary, StoreKey key)
    {
        Fail(nameof(ValueOf));
        Held(dictionary);
        if (dictionary == Global)
        {
            Assert.Equal(StoreKey.PrimaryService, key);
            return NamesAService ? Service : 0;
        }

        Assert.Equal(Ipv4Entry, dictionary);
        return Texts.ContainsKey(key) || NotText.Contains(key) ? ValueBase + (nint)key : 0;
    }

    public bool IsText(nint reference)
    {
        Fail(nameof(IsText));
        Borrowed(reference);
        return reference == Service ? ServiceIsText : !NotText.Contains(KeyOf(reference));
    }

    public nint TextLength(nint text)
    {
        Fail(nameof(TextLength));
        Borrowed(text);
        var key = KeyOf(text);
        return SaysItsLengthIs.TryGetValue(key, out var length) ? length : Texts[key].Length;
    }

    public void CopyText(nint text, Span<char> into)
    {
        Fail(nameof(CopyText));
        Borrowed(text);
        var held = Texts[KeyOf(text)];

        // The room given is never more than the text's length: the real call fails outright beyond it.
        Assert.True(into.Length <= held.Length, "More characters were asked for than the text has.");
        held.AsSpan(0, into.Length).CopyTo(into);
        CharactersCopied += into.Length;
    }

    public void Release(nint reference)
    {
        // Only what was handed over to be released is released, and each once.
        Assert.Contains(reference, new[] { Global, Ipv4Entry, DhcpEntry });
        Held(reference);
        Released.Add(reference);
    }

    private static StoreKey KeyOf(nint reference) => (StoreKey)(int)(reference - ValueBase);

    private StoreCopy HandOver(nint reference)
    {
        Copied.Add(reference);
        return new StoreCopy(reference, 0);
    }

    // What an entry holds is borrowed from it, and is used only while the entry is held.
    private void Borrowed(nint reference) => Held(reference == Service ? Global : Ipv4Entry);

    // What is used was handed over and has not been given back.
    private void Held(nint reference) =>
        Assert.True(Copied.Count(copied => copied == reference) > Released.Count(released => released == reference), "Something was used that is not held.");

    private void Fail(string call)
    {
        if (Failing == call)
        {
            throw FailsWith(call);
        }
    }
}
