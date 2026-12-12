using System.Runtime.InteropServices;
using System.Text;
using static SwitchBoard.Root.MacOS.Native.DarwinNative;

namespace SwitchBoard.Root.MacOS.Native;

/// <summary>Owns Create/Copy results for one operation. Get results remain borrowed.</summary>
internal sealed class CoreFoundationScope : IDisposable
{
    private const uint Utf8 = 0x08000100;
    private const int Signed64 = 4;
    private static readonly nint Library = NativeLibrary.Load(CoreFoundation);
    private static readonly nint Keys = NativeLibrary.GetExport(Library, "kCFTypeDictionaryKeyCallBacks");
    private static readonly nint Values = NativeLibrary.GetExport(Library, "kCFTypeDictionaryValueCallBacks");
    private static readonly nint Elements = NativeLibrary.GetExport(Library, "kCFTypeArrayCallBacks");
    internal static readonly nint True = Marshal.ReadIntPtr(NativeLibrary.GetExport(Library, "kCFBooleanTrue"));
    private readonly List<nint> _owned = [];

    internal nint Own(nint value)
    {
        if (value == 0)
        {
            throw new IOException("System Configuration returned no value.");
        }

        _owned.Add(value);
        return value;
    }

    internal nint Text(string value)
    {
        if (value.Contains('\0'))
        {
            throw new IOException("Embedded null in a preference string.");
        }

        return Own(CFStringCreateWithCString(0, value, Utf8));
    }

    internal static string ReadText(nint value)
    {
        Require(value, CFStringGetTypeID());
        var length = CFStringGetLength(value);
        if (length is < 0 or > 65536)
        {
            throw new IOException("Preference string exceeds its limit.");
        }

        var buffer = new byte[length * 4 + 1];
        if (CFStringGetCString(value, buffer, buffer.Length, Utf8) == 0)
        {
            throw new IOException("Invalid preference text.");
        }

        var text = Encoding.UTF8.GetString(buffer.AsSpan(0, System.Array.IndexOf(buffer, (byte)0)));
        return text.Length == length ? text : throw new IOException("Truncated preference text.");
    }

    internal static void Require(nint value, nuint type)
    {
        if (value == 0 || CFGetTypeID(value) != type)
        {
            throw new IOException("Unexpected System Configuration value.");
        }
    }

    internal nint Number(long number) => Own(CFNumberCreate(0, Signed64, in number));

    internal static bool TryInteger(nint value, out long number)
    {
        number = 0;
        return CFGetTypeID(value) == CFNumberGetTypeID() && CFNumberIsFloatType(value) == 0 &&
            CFNumberGetValue(value, Signed64, out number) != 0;
    }

    internal nint Array(ReadOnlySpan<nint> values) => Own(CFArrayCreate(0, values, values.Length, Elements));

    internal nint Dictionary() => Own(CFDictionaryCreateMutable(0, 0, Keys, Values));

    internal void Set(nint dictionary, string key, nint value) => CFDictionarySetValue(dictionary, Text(key), value);

    internal nint Get(nint dictionary, string key)
    {
        Require(dictionary, CFDictionaryGetTypeID());
        return CFDictionaryGetValue(dictionary, Text(key));
    }

    internal static Dictionary<string, nint> ReadDictionary(nint dictionary)
    {
        Require(dictionary, CFDictionaryGetTypeID());
        var count = CFDictionaryGetCount(dictionary);
        if (count is < 0 or > 1024)
        {
            throw new IOException("Preference dictionary exceeds its limit.");
        }

        var keys = new nint[count];
        var values = new nint[count];
        CFDictionaryGetKeysAndValues(dictionary, keys, values);
        var result = new Dictionary<string, nint>(StringComparer.Ordinal);
        for (var i = 0; i < count; i++)
        {
            result.Add(ReadText(keys[i]), values[i]);
        }

        return result;
    }

    public void Dispose()
    {
        for (var i = _owned.Count - 1; i >= 0; i--)
        {
            CFRelease(_owned[i]);
        }

        _owned.Clear();
    }
}
