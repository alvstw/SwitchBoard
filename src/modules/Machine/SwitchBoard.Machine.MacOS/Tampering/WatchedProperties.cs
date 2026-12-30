using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

internal static class WatchedProperties
{
    private static readonly UTF8Encoding ExactText = new(false, true);
    private static readonly PropertyListFile Files = new(new PropertyListReader(PropertyListLimits.Default with
    {
        MostBytes = 4 * 1024 * 1024,
        // Allow a full set of 4,096 services with their proxy fields, while bounding expanded plists.
        MostValues = 80_000,
    }));

    public static Result<PropertyListDictionary> Read(string path) => Files.ReadDictionary(path);

    public static Dictionary<string, PropertyListValue> Select(PropertyListDictionary source, string[] keys)
    {
        var fields = new Dictionary<string, PropertyListValue>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            if (source[key] is { } value)
            {
                fields.Add(key, value);
            }
        }

        return fields;
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Only selected fields contribute. Type tags, counts and length-prefixed UTF-8 prevent distinct
    // values from joining into the same bytes. Dictionary order is immaterial, array order is retained.
    public static UnitResult Add(
        WatchedMembers members,
        string identity,
        IReadOnlyDictionary<string, PropertyListValue> fields,
        string? detail = null)
    {
        using var bytes = new MemoryStream();
        using var writer = new BinaryWriter(bytes, ExactText);
        try
        {
            Write(writer, new PropertyListDictionary(fields));
        }
        catch (EncoderFallbackException)
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "A watched field contains invalid text.");
        }

        return members.Add(identity, Fingerprint.Of(bytes.GetBuffer().AsSpan(0, (int)bytes.Length)), detail);
    }

    private static void Write(BinaryWriter writer, PropertyListValue value)
    {
        switch (value)
        {
            case PropertyListDictionary dictionary:
                writer.Write((byte)'D');
                writer.Write(dictionary.Entries.Count);
                foreach (var (key, item) in dictionary.Entries.OrderBy(pair => pair.Key, StringComparer.Ordinal))
                {
                    writer.Write(key);
                    Write(writer, item);
                }

                break;
            case PropertyListArray array:
                writer.Write((byte)'A');
                writer.Write(array.Items.Count);
                foreach (var item in array.Items)
                {
                    Write(writer, item);
                }

                break;
            case PropertyListText text:
                writer.Write((byte)'S');
                writer.Write(text.Value);
                break;
            case PropertyListInteger number:
                writer.Write((byte)'I');
                writer.Write(number.Value);
                break;
            case PropertyListBoolean flag:
                writer.Write((byte)'B');
                writer.Write(flag.Value);
                break;
            case PropertyListData data:
                writer.Write((byte)'X');
                writer.Write(data.Bytes.Length);
                writer.Write(data.Bytes.AsSpan());
                break;
            case PropertyListReal real:
                writer.Write((byte)'R');
                writer.Write(real.Value);
                break;
            case PropertyListDate date:
                writer.Write((byte)'T');
                writer.Write(date.Value.UtcTicks);
                break;
            default:
                throw new InvalidOperationException("Unknown property list value.");
        }
    }
}
