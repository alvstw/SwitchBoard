using CSharpFunctionalExtensions;
using SwitchBoard.Machine.MacOS.Files;

namespace SwitchBoard.Machine.MacOS.PropertyLists;

/// <summary>Reads a file of this Mac's as input, as <see cref="BoundedFile.Read"/> does. A test answers in its place.</summary>
internal delegate Result<byte[], SourceReadError> FileCall(string path, int most);

/// <summary>Reads bytes as a property list, as <see cref="PropertyListReader.Read"/> does. A test answers in its place.</summary>
internal delegate Result<PropertyListValue, SourceReadError> ListCall(byte[] bytes);

/// <summary>
/// A property list in a file of this Mac's: the file read as input, and what it holds read as a property list.
/// Every source that reads such a file reads it through this, so that all of them are bounded the same way.
/// </summary>
internal sealed class PropertyListFile(PropertyListLimits limits, FileCall open, ListCall parse)
{
    public PropertyListFile(PropertyListReader reader)
        : this(reader.Limits, BoundedFile.Read, bytes => reader.Read(bytes))
    {
    }

    public Result<PropertyListValue, SourceReadError> Read(string path) =>
        open(path, limits.MostBytes).Bind(bytes => parse(bytes));

    /// <summary>The file's outermost value as a dictionary, which is what every file read here is.</summary>
    public Result<PropertyListDictionary, SourceReadError> ReadDictionary(string path) =>
        Read(path).Bind(Result<PropertyListDictionary, SourceReadError> (list) => list is PropertyListDictionary dictionary
            ? dictionary
            : new SourceReadError(ReadFault.NotAPlainValue, "It is a property list, and not the dictionary it was when this was verified."));
}
