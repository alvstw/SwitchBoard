namespace SwitchBoard.Root.MacOS.SystemProxy;

public sealed record ProxyService(string LocationId, string ServiceId);

/// <summary>Opaque property lists preserve values outside the proxy keys SwitchBoard writes.</summary>
public sealed record ProxyValue(string? Text = null, long? Number = null, string[]? Strings = null, byte[]? PropertyList = null)
{
    internal bool SameAs(ProxyValue? other) =>
        other is not null && Text == other.Text && Number == other.Number &&
        (Strings is null ? other.Strings is null : other.Strings is not null && Strings.SequenceEqual(other.Strings)) &&
        (PropertyList is null ? other.PropertyList is null : other.PropertyList is not null && PropertyList.SequenceEqual(other.PropertyList));

    internal bool IsValid =>
        (Text is null ? 0 : 1) + (Number is null ? 0 : 1) + (Strings is null ? 0 : 1) + (PropertyList is null ? 0 : 1) == 1 &&
        Text?.Contains('\0') != true && Strings?.Any(s => s is null || s.Contains('\0')) != true && PropertyList is not { Length: 0 };

    public override string ToString() => "ProxyValue";
}

// A missing key differs from a present zero or empty array. A missing dictionary is represented by null.
public sealed record ProxySettings(Dictionary<string, ProxyValue> Values);

public sealed record PreservedProxyEdit(ProxyService Service, string Key);

public sealed record SystemProxyRestoreReport(int RestoredCount,
    IReadOnlyList<PreservedProxyEdit> PreservedAdminEdits, IReadOnlyList<ProxyService> UnresolvedServices);

internal sealed record ProxyJournalEntry(ProxyService Service, ProxySettings? Original);

internal sealed record SystemProxyJournal(int SchemaVersion, long Generation, DateTimeOffset WrittenAtUtc,
    ProxySettings Applied, ProxyJournalEntry[] Services);
