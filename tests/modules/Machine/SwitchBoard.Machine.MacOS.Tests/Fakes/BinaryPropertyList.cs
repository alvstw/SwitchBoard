using System.Buffers.Binary;
using System.Text;

namespace SwitchBoard.Machine.MacOS.Tests.Fakes;

/// <summary>
/// Writes a binary property list, for tests: every kind of value, and the one thing the format allows that a
/// tree does not, a value written once and named in many places. A node is known by which object it is, so the
/// same node given twice is written once and named twice.
/// </summary>
internal static class BinaryPropertyList
{
    internal abstract class Node;

    internal sealed class Dict(params (Node Key, Node Value)[] entries) : Node
    {
        public (Node Key, Node Value)[] Entries => entries;
    }

    internal sealed class List(params Node[] items) : Node
    {
        public Node[] Items => items;
    }

    /// <summary>Text. <paramref name="wide"/> writes it as UTF-16, which the format uses for whatever is not ASCII.</summary>
    internal sealed class Text(string value, bool wide = false) : Node
    {
        public string Value => value;

        public bool Wide => wide || value.Any(character => character > 0x7F);
    }

    internal sealed class Integer(long value) : Node
    {
        public long Value => value;
    }

    /// <summary>A whole number in sixteen bytes, which is how the format holds one too large for eight.</summary>
    internal sealed class Huge(UInt128 value) : Node
    {
        public UInt128 Value => value;
    }

    internal sealed class Real(double value) : Node
    {
        public double Value => value;
    }

    internal sealed class Bool(bool value) : Node
    {
        public bool Value => value;
    }

    /// <summary>A date, as the format holds it: seconds from the first instant of 2001.</summary>
    internal sealed class Date(double seconds) : Node
    {
        public double Seconds => seconds;
    }

    internal sealed class Data(byte[] bytes) : Node
    {
        public byte[] Bytes => bytes;
    }

    /// <summary>An object written exactly as given: for the kinds the format has and a plain property list does not.</summary>
    internal sealed class Raw(params byte[] bytes) : Node
    {
        public byte[] Bytes => bytes;
    }

    public static byte[] Write(Node root)
    {
        var numbered = new Dictionary<Node, int>(ReferenceEqualityComparer.Instance);
        var ordered = new List<Node>();
        Number(root, numbered, ordered);

        var referenceSize = SizeFor(ordered.Count);
        using var stream = new MemoryStream();
        stream.Write("bplist00"u8);

        var offsets = new List<long>();
        foreach (var node in ordered)
        {
            offsets.Add(stream.Position);
            WriteNode(stream, node, numbered, referenceSize);
        }

        var tableAt = stream.Position;
        var offsetSize = SizeFor(tableAt);
        foreach (var offset in offsets)
        {
            WriteNumber(stream, offset, offsetSize);
        }

        Span<byte> trailer = stackalloc byte[32];
        trailer[6] = (byte)offsetSize;
        trailer[7] = (byte)referenceSize;
        BinaryPrimitives.WriteInt64BigEndian(trailer[8..], ordered.Count);
        BinaryPrimitives.WriteInt64BigEndian(trailer[16..], 0);
        BinaryPrimitives.WriteInt64BigEndian(trailer[24..], tableAt);
        stream.Write(trailer);
        return stream.ToArray();
    }

    // Not by calling itself: a test nests a list tens of thousands deep, to see what the library makes of it.
    private static void Number(Node root, Dictionary<Node, int> numbered, List<Node> ordered)
    {
        var waiting = new Stack<Node>();
        waiting.Push(root);
        while (waiting.TryPop(out var node))
        {
            if (!numbered.TryAdd(node, ordered.Count))
            {
                continue;
            }

            ordered.Add(node);
            switch (node)
            {
                case Dict dictionary:
                    foreach (var (key, value) in dictionary.Entries)
                    {
                        waiting.Push(key);
                        waiting.Push(value);
                    }

                    break;
                case List list:
                    foreach (var item in list.Items)
                    {
                        waiting.Push(item);
                    }

                    break;
            }
        }
    }

    private static void WriteNode(Stream stream, Node node, Dictionary<Node, int> numbered, int referenceSize)
    {
        switch (node)
        {
            case Bool boolean:
                stream.WriteByte(boolean.Value ? (byte)0x09 : (byte)0x08);
                break;
            case Integer integer:
                stream.WriteByte(0x13);
                WriteNumber(stream, integer.Value, 8);
                break;
            case Huge huge:
                stream.WriteByte(0x14);
                Span<byte> sixteen = stackalloc byte[16];
                BinaryPrimitives.WriteUInt128BigEndian(sixteen, huge.Value);
                stream.Write(sixteen);
                break;
            case Real real:
                stream.WriteByte(0x23);
                WriteNumber(stream, BitConverter.DoubleToInt64Bits(real.Value), 8);
                break;
            case Date date:
                stream.WriteByte(0x33);
                WriteNumber(stream, BitConverter.DoubleToInt64Bits(date.Seconds), 8);
                break;
            case Data data:
                WriteMarker(stream, 0x40, data.Bytes.Length);
                stream.Write(data.Bytes);
                break;
            case Text { Wide: false } text:
                WriteMarker(stream, 0x50, text.Value.Length);
                stream.Write(Encoding.ASCII.GetBytes(text.Value));
                break;
            case Text text:
                WriteMarker(stream, 0x60, text.Value.Length);
                stream.Write(Encoding.BigEndianUnicode.GetBytes(text.Value));
                break;
            case List list:
                WriteMarker(stream, 0xA0, list.Items.Length);
                foreach (var item in list.Items)
                {
                    WriteNumber(stream, numbered[item], referenceSize);
                }

                break;
            case Dict dictionary:
                WriteMarker(stream, 0xD0, dictionary.Entries.Length);
                foreach (var (key, _) in dictionary.Entries)
                {
                    WriteNumber(stream, numbered[key], referenceSize);
                }

                foreach (var (_, value) in dictionary.Entries)
                {
                    WriteNumber(stream, numbered[value], referenceSize);
                }

                break;
            case Raw raw:
                stream.Write(raw.Bytes);
                break;
            default:
                throw new InvalidOperationException("A kind of node this writer does not know.");
        }
    }

    // A count below fifteen is in the marker itself. A larger one follows it, as a whole number of its own.
    private static void WriteMarker(Stream stream, byte kind, int count)
    {
        if (count < 15)
        {
            stream.WriteByte((byte)(kind | count));
            return;
        }

        stream.WriteByte((byte)(kind | 0x0F));
        stream.WriteByte(0x12);
        WriteNumber(stream, count, 4);
    }

    private static void WriteNumber(Stream stream, long value, int size)
    {
        Span<byte> eight = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(eight, value);
        stream.Write(eight[(8 - size)..]);
    }

    private static int SizeFor(long largest) => largest switch
    {
        < 0x100 => 1,
        < 0x10000 => 2,
        _ => 4,
    };
}
