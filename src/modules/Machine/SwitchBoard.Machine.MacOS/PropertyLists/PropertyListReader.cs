using System.Collections.Immutable;
using System.Runtime.InteropServices;
using CSharpFunctionalExtensions;

namespace SwitchBoard.Machine.MacOS.PropertyLists;

/// <summary>
/// Reads a property list: bytes in, XML or binary, and a bounded tree of plain values out. The parsing is the
/// system's own library's, which is what wrote the file. No program is started to do it.
/// </summary>
/// <remarks>
/// <para>
/// The bytes are input. They are bounded before the library sees them; what the library makes of them is
/// bounded again as it is taken out, in depth, in number, and in how much text and data it holds. The second
/// bound is not a formality: a binary property list may name one value in many places, so a file of a few
/// hundred bytes can stand for a tree of billions. The library keeps such a value once. Taken out as a tree it
/// would be copied each time it is met, and the limits are what stops that.
/// </para>
/// <para>
/// The library's own limits, observed on macOS 27.0.1 with a throwaway program: it refuses a list nested deeper
/// than 512 levels, in either format, and a binary list that contains itself, and it does not fall over on
/// either. It reads the old text format as well, in which nearly any text is a list; that format is refused
/// here. Asked for an element an array does not have, it ends the program, so nothing here asks by position:
/// a dictionary and an array are each copied out whole, by their own count.
/// </para>
/// <para>
/// Every signature, width, and constant used here is that of the CoreFoundation headers of the macOS SDK:
/// CFBase.h, CFData.h, CFPropertyList.h, CFDictionary.h, CFArray.h, CFString.h, CFNumber.h, CFDate.h. CFIndex,
/// CFTypeID, and CFOptionFlags are 64 bits, Boolean is one byte, UniChar two, and CFRange two CFIndex passed
/// by value. The adapter's tests hold each of them to those headers, for arm64 and for x86_64, on a Mac that
/// has an SDK.
/// </para>
/// </remarks>
internal sealed partial class PropertyListReader(PropertyListLimits limits)
{
    internal const nuint Immutable = 0;
    internal const nint XmlFormat = 100;
    internal const nint BinaryFormat = 200;
    internal const nint SignedInteger64 = 4;
    internal const nint Float64 = 6;

    // A date in a property list is seconds from the first instant of 2001, in UTC.
    private static readonly DateTimeOffset DateOrigin = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly double EarliestDate = (DateTimeOffset.MinValue - DateOrigin).TotalSeconds;

    // The first number of seconds that is past every date that can be held, and not the last that can: the
    // latest date there is, is one tick short of the year 10000, and a number of seconds this large cannot tell
    // the two apart. Worked out, it is the first instant of that year, so a date is held only below it.
    private static readonly double PastTheLatestDate = (DateTimeOffset.MaxValue - DateOrigin).TotalSeconds;

    private static readonly Lazy<Kinds> Known = new(() => new Kinds());

    private long _outstanding;

    public PropertyListLimits Limits => limits;

    /// <summary>
    /// How many references into the system's library this reader holds now, by its own count: one more for
    /// each it takes, one less for each it lets go of. Between two readings it is zero, and a test holds it to
    /// that. It says that every reference taken was let go of. It cannot say that the library was told to
    /// release it, since the same lines keep the count: a test that measures the process holds that.
    /// </summary>
    internal long Outstanding => Interlocked.Read(ref _outstanding);

    public Result<PropertyListValue, SourceReadError> Read(ReadOnlySpan<byte> bytes)
    {
        // SECURITY INVARIANT: the library is handed no more than the limit. What is larger is refused unparsed.
        if (bytes.Length > limits.MostBytes)
        {
            return new SourceReadError(ReadFault.TooLarge, $"It is larger than the {limits.MostBytes} bytes that are read.");
        }

        // The library takes its own copy of the bytes, so nothing of the caller's is held past this call.
        using var data = Own(CFDataCreate(0, bytes, bytes.Length));
        if (data.IsNothing)
        {
            return new SourceReadError(ReadFault.CallFailed, "The system's library did not take the bytes.");
        }

        // Every reference the library hands over is this method's to release: the list, and the error it sets
        // when there is none. Both are taken into a holder at once, so that no path below can leave one behind.
        // The library writes the error only when it has one, so both start as nothing.
        nint format = 0;
        nint error = 0;
        var parsed = CFPropertyListCreateWithData(0, data.Reference, Immutable, ref format, ref error);
        using var failure = Own(error);
        using var list = Own(parsed);
        if (list.IsNothing)
        {
            return new SourceReadError(ReadFault.NotAPropertyList, "It is not a property list.");
        }

        if (format is not (XmlFormat or BinaryFormat))
        {
            return new SourceReadError(ReadFault.OldStyle, "It is a property list in the old text format, which is not read.");
        }

        return new Walk(limits).Take(list.Reference, depth: 1);
    }

    private Owned Own(nint reference)
    {
        if (reference != 0)
        {
            Interlocked.Increment(ref _outstanding);
        }

        return new Owned(this, reference);
    }

    /// <summary>A reference the library handed over to be released, released when it goes out of scope.</summary>
    private readonly struct Owned(PropertyListReader reader, nint reference) : IDisposable
    {
        public nint Reference => reference;

        public bool IsNothing => reference == 0;

        // SECURITY INVARIANT: what the library handed over is released here, once, on every path out of a
        // reading. A reader that did not would grow the program that hosts it by every file it reads, for as
        // long as the program runs: the adapter's tests read many thousands of lists and measure the process.
        public void Dispose()
        {
            if (reference != 0)
            {
                CFRelease(reference);
                Interlocked.Decrement(ref reader._outstanding);
            }
        }
    }

    /// <summary>
    /// Takes one list out of the library, counting as it goes. What it is handed it only borrows: a value inside
    /// a list belongs to the list, and is neither kept nor released here.
    /// </summary>
    private sealed class Walk(PropertyListLimits limits)
    {
        private int _values;
        private long _content;

        // SECURITY INVARIANT: every value is counted before it is taken, and the count is of values met, not of
        // values the file holds: one value named in a thousand places is a thousand. Depth, number, and content
        // each stop the walk at the limit, and what was taken until then is dropped with it.
        public Result<PropertyListValue, SourceReadError> Take(nint value, int depth)
        {
            if (depth > limits.MostDepth)
            {
                return new SourceReadError(ReadFault.TooDeep, $"It is nested deeper than the {limits.MostDepth} levels that are read.");
            }

            if (++_values > limits.MostValues)
            {
                return TooManyValues();
            }

            var kinds = Known.Value;
            var kind = CFGetTypeID(value);
            if (kind == kinds.Dictionary)
            {
                return TakeDictionary(value, depth);
            }

            if (kind == kinds.Array)
            {
                return TakeArray(value, depth);
            }

            if (kind == kinds.Text)
            {
                return TakeText(value).Map(PropertyListValue (text) => new PropertyListText(text));
            }

            if (kind == kinds.Boolean)
            {
                return new PropertyListBoolean(CFBooleanGetValue(value));
            }

            if (kind == kinds.Number)
            {
                return TakeNumber(value);
            }

            if (kind == kinds.Date)
            {
                // SECURITY INVARIANT: a date that cannot be held is refused before anything is worked out from
                // it. The reader answers for every value a list can hold and throws for none of them: a source
                // that throws is taken for a defect in SwitchBoard, and not for what the file said.
                var seconds = CFDateGetAbsoluteTime(value);
                return double.IsFinite(seconds) && seconds >= EarliestDate && seconds < PastTheLatestDate
                    ? new PropertyListDate(DateOrigin + TimeSpan.FromSeconds(seconds))
                    : new SourceReadError(ReadFault.NotAPlainValue, "It holds a date that cannot be held as one.");
            }

            if (kind == kinds.Data)
            {
                return TakeData(value);
            }

            return new SourceReadError(ReadFault.NotAPlainValue, "It holds a value of a kind a property list does not have.");
        }

        private Result<PropertyListValue, SourceReadError> TakeDictionary(nint dictionary, int depth)
        {
            // The count is checked before anything is made to hold that many.
            var count = CFDictionaryGetCount(dictionary);
            if (count < 0 || count > limits.MostValues - _values)
            {
                return TooManyValues();
            }

            var keys = new nint[count];
            var values = new nint[count];
            CFDictionaryGetKeysAndValues(dictionary, keys, values);

            var entries = new Dictionary<string, PropertyListValue>((int)count, StringComparer.Ordinal);
            for (var index = 0; index < keys.Length; index++)
            {
                if (CFGetTypeID(keys[index]) != Known.Value.Text)
                {
                    return new SourceReadError(ReadFault.NotAPlainValue, "It holds a dictionary with a key that is not text.");
                }

                var key = TakeText(keys[index]);
                if (key.IsFailure)
                {
                    return key.Error;
                }

                var taken = Take(values[index], depth + 1);
                if (taken.IsFailure)
                {
                    return taken.Error;
                }

                if (!entries.TryAdd(key.Value, taken.Value))
                {
                    return new SourceReadError(ReadFault.NotAPlainValue, "It holds a dictionary that has one key twice.");
                }
            }

            return new PropertyListDictionary(entries);
        }

        private Result<PropertyListValue, SourceReadError> TakeArray(nint array, int depth)
        {
            var count = CFArrayGetCount(array);
            if (count < 0 || count > limits.MostValues - _values)
            {
                return TooManyValues();
            }

            // Copied out whole, by the array's own count. The library is never asked for an element by position.
            var values = new nint[count];
            CFArrayGetValues(array, new CFRange(0, count), values);

            var items = new List<PropertyListValue>((int)count);
            foreach (var value in values)
            {
                var taken = Take(value, depth + 1);
                if (taken.IsFailure)
                {
                    return taken.Error;
                }

                items.Add(taken.Value);
            }

            return new PropertyListArray(items);
        }

        private Result<string, SourceReadError> TakeText(nint text)
        {
            var length = CFStringGetLength(text);
            if (!Admit(length))
            {
                return TooMuchContent();
            }

            return string.Create((int)length, text, static (characters, held) =>
                CFStringGetCharacters(held, new CFRange(0, characters.Length), MemoryMarshal.Cast<char, ushort>(characters)));
        }

        private Result<PropertyListValue, SourceReadError> TakeNumber(nint number)
        {
            if (CFNumberIsFloatType(number))
            {
                // A real number is taken as the library holds it, whatever it is: not a number, or infinite, too.
                _ = CFNumberGetReal(number, Float64, out var real);
                return new PropertyListReal(real);
            }

            // The library says when a number does not fit, and one that does not fit is not rounded to one that
            // does. On macOS 27.0.1 it does not come to that: the library cuts a wider number down to 64 bits
            // as it parses, in either format, so what is taken here is what macOS's own programs read.
            return CFNumberGetInteger(number, SignedInteger64, out var integer)
                ? new PropertyListInteger(integer)
                : new SourceReadError(ReadFault.NotAPlainValue, "It holds a whole number that does not fit in 64 bits.");
        }

        private Result<PropertyListValue, SourceReadError> TakeData(nint data)
        {
            var length = CFDataGetLength(data);
            if (!Admit(length))
            {
                return TooMuchContent();
            }

            var bytes = new byte[length];
            CFDataGetBytes(data, new CFRange(0, length), bytes);
            return new PropertyListData(ImmutableCollectionsMarshal.AsImmutableArray(bytes));
        }

        // Text and data are counted before they are copied, so that what is refused is never made.
        private bool Admit(nint length)
        {
            if (length < 0 || length > limits.MostContent - _content)
            {
                return false;
            }

            _content += length;
            return true;
        }

        private SourceReadError TooManyValues() => new(ReadFault.TooManyValues, $"It holds more than the {limits.MostValues} values that are read.");

        private SourceReadError TooMuchContent() => new(ReadFault.TooMuchContent, $"It holds more than the {limits.MostContent} characters and bytes of text and data that are read.");
    }

    /// <summary>The numbers the library knows its kinds of value by. They are asked for once.</summary>
    private sealed class Kinds
    {
        public nuint Dictionary { get; } = CFDictionaryGetTypeID();

        public nuint Array { get; } = CFArrayGetTypeID();

        public nuint Text { get; } = CFStringGetTypeID();

        public nuint Number { get; } = CFNumberGetTypeID();

        public nuint Boolean { get; } = CFBooleanGetTypeID();

        public nuint Date { get; } = CFDateGetTypeID();

        public nuint Data { get; } = CFDataGetTypeID();
    }

    /// <summary>CFRange: where a stretch begins and how long it is, two CFIndex passed by value.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal readonly struct CFRange(nint location, nint length)
    {
        public readonly nint Location = location;
        public readonly nint Length = length;
    }

    // CFDataRef CFDataCreate(CFAllocatorRef, const UInt8 *, CFIndex). The caller releases what it returns.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDataCreate(nint allocator, ReadOnlySpan<byte> bytes, nint length);

    // CFPropertyListRef CFPropertyListCreateWithData(CFAllocatorRef, CFDataRef, CFOptionFlags, CFPropertyListFormat *, CFErrorRef *).
    // The caller releases what it returns, and the error when one is set.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFPropertyListCreateWithData(nint allocator, nint data, nuint options, ref nint format, ref nint error);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFRelease(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFGetTypeID(nint reference);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFArrayGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFStringGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFNumberGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFBooleanGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDateGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDataGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDictionaryGetCount(nint dictionary);

    // void CFDictionaryGetKeysAndValues(CFDictionaryRef, const void **keys, const void **values): each array
    // has room for CFDictionaryGetCount pointers. What it fills in is borrowed.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFDictionaryGetKeysAndValues(nint dictionary, Span<nint> keys, Span<nint> values);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFArrayGetCount(nint array);

    // void CFArrayGetValues(CFArrayRef, CFRange, const void **values). The range must lie within the array.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFArrayGetValues(nint array, CFRange range, Span<nint> values);

    // CFIndex CFStringGetLength(CFStringRef): in units of UTF-16.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFStringGetLength(nint text);

    // void CFStringGetCharacters(CFStringRef, CFRange, UniChar *buffer). The range must lie within the text.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFStringGetCharacters(nint text, CFRange range, Span<ushort> buffer);

    [LibraryImport(MacLibraries.CoreFoundation)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFBooleanGetValue(nint boolean);

    [LibraryImport(MacLibraries.CoreFoundation)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFNumberIsFloatType(nint number);

    // Boolean CFNumberGetValue(CFNumberRef, CFNumberType, void *valuePtr): false when the value did not fit.
    [LibraryImport(MacLibraries.CoreFoundation, EntryPoint = "CFNumberGetValue")]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFNumberGetInteger(nint number, nint type, out long value);

    [LibraryImport(MacLibraries.CoreFoundation, EntryPoint = "CFNumberGetValue")]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFNumberGetReal(nint number, nint type, out double value);

    // CFAbsoluteTime CFDateGetAbsoluteTime(CFDateRef): a double.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial double CFDateGetAbsoluteTime(nint date);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDataGetLength(nint data);

    // void CFDataGetBytes(CFDataRef, CFRange, UInt8 *buffer). The range must lie within the data.
    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFDataGetBytes(nint data, CFRange range, Span<byte> buffer);
}
