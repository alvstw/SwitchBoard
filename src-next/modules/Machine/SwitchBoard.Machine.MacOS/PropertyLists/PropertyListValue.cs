using System.Collections.Immutable;

namespace SwitchBoard.Machine.MacOS.PropertyLists;

/// <summary>
/// One value of a property list, as a plain value of this program's own. There are eight kinds and no other: a
/// dictionary, an array, text, an integer, a real number, a boolean, a date, and data. Nothing of the system's
/// library is left in it: it holds no reference that has to be released.
/// </summary>
internal abstract record PropertyListValue
{
    /// <summary>The value under a key, when this is a dictionary that has it. Keys are compared exactly.</summary>
    public PropertyListValue? this[string key] =>
        this is PropertyListDictionary dictionary && dictionary.Entries.TryGetValue(key, out var value) ? value : null;
}

/// <summary>Values under text keys. A property list has no other kind of key.</summary>
internal sealed record PropertyListDictionary(IReadOnlyDictionary<string, PropertyListValue> Entries) : PropertyListValue;

internal sealed record PropertyListArray(IReadOnlyList<PropertyListValue> Items) : PropertyListValue;

/// <summary>Text, exactly as the list holds it. It is still input: whoever uses it holds it to what it should be.</summary>
internal sealed record PropertyListText(string Value) : PropertyListValue;

internal sealed record PropertyListInteger(long Value) : PropertyListValue;

internal sealed record PropertyListReal(double Value) : PropertyListValue;

internal sealed record PropertyListBoolean(bool Value) : PropertyListValue;

internal sealed record PropertyListDate(DateTimeOffset Value) : PropertyListValue;

internal sealed record PropertyListData(ImmutableArray<byte> Bytes) : PropertyListValue;
