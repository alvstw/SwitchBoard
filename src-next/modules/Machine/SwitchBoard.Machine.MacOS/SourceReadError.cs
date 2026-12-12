using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Posture;

namespace SwitchBoard.Machine.MacOS;

/// <summary>What stopped something of this Mac's from being read. Each is a thing that was met, not a guess at why.</summary>
internal enum ReadFault
{
    /// <summary>Nothing is at the path.</summary>
    NotThere,

    /// <summary>macOS refused the account this program runs as.</summary>
    Refused,

    /// <summary>The path is a link, or goes through one.</summary>
    Link,

    /// <summary>What is at the path is not a regular file.</summary>
    NotAFile,

    /// <summary>What is at the path, where a folder was expected, is not one.</summary>
    NotAFolder,

    /// <summary>More bytes than are read.</summary>
    TooLarge,

    /// <summary>The system call failed for another reason.</summary>
    CallFailed,

    /// <summary>This macOS does not have a call that is read by, or the library the call is in.</summary>
    CallNotThere,

    /// <summary>The bytes are no property list.</summary>
    NotAPropertyList,

    /// <summary>A property list in the old text format, in which nearly any text is one. It is not read.</summary>
    OldStyle,

    /// <summary>Nested deeper than is read.</summary>
    TooDeep,

    /// <summary>More values than are read.</summary>
    TooManyValues,

    /// <summary>More text and data than is read.</summary>
    TooMuchContent,

    /// <summary>A value of a kind a plain property list does not have, or one that cannot be held as one.</summary>
    NotAPlainValue,
}

/// <summary>
/// Something of this Mac's could not be read, and what was met. Its message is written here, names nothing but
/// what was met, and is what a reading that is not read says as its detail.
/// </summary>
internal sealed record SourceReadError(ReadFault Fault, string Message) : Error(ErrorCode.Unavailable, Message)
{
    /// <summary>The reason a reading gives for this. Whatever is neither missing, refused, nor a failed call was read and not understood.</summary>
    public NotReadReason Why => Fault switch
    {
        ReadFault.NotThere or ReadFault.CallNotThere => NotReadReason.NotThere,
        ReadFault.Refused => NotReadReason.Refused,
        ReadFault.CallFailed => NotReadReason.Failed,
        _ => NotReadReason.NotUnderstood,
    };
}
