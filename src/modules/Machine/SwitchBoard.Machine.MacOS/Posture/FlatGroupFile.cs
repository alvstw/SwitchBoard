using System.Text;
using CSharpFunctionalExtensions;
using SwitchBoard.Machine.MacOS.Files;

namespace SwitchBoard.Machine.MacOS.Posture;

/// <summary>
/// The flat file of groups, read for one thing: whom it names as the members of a group. It is not where macOS
/// keeps who is in a group. It is what the call that asks for a group answers from when macOS's directory
/// service does not answer, and that is the only reason it is read here: to tell such an answer from the
/// directory service's own.
/// </summary>
/// <remarks>
/// <para>
/// How the system's library reads this file is in its public source, Libinfo, in lookup.subproj/file_module.c:
/// a line at a time, a line that begins with "#" passed over, a line taken for a group when it is four parts
/// with colons between them, and the fourth part cut at its commas into the members, each without the spaces
/// and tabs around it. The first line whose name is the one asked for is the answer.
/// </para>
/// <para>
/// What is read here is never less than that: every line for the group is taken and not only the first, and a
/// line with more than four parts is taken too. Whoever asks uses the names to refuse an answer, never to make
/// one, so a name too many closes and a name too few would open.
/// </para>
/// </remarks>
internal static class FlatGroupFile
{
    /// <summary>The most of the file that is read. As macOS ships it, it is a few kilobytes.</summary>
    internal const int MostBytes = 64 * 1024;

    /// <summary>
    /// The longest line that is taken. The system's library reads a line into 4096 bytes, and what is longer it
    /// reads as two lines, so a file with such a line is not one this can say the same of as the library does.
    /// </summary>
    internal const int LongestLine = 4094;

    // Bytes that are not text are refused, and not replaced by a character that stands for "something was here".
    private static readonly UTF8Encoding ExactText = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Every account the file names as a member of <paramref name="group"/>. None, when it has no line for the group.</summary>
    // SECURITY INVARIANT: the file is input, read with a size limit and through no link, and it is taken whole
    // or not at all. A file that is not lines of text as the system's library reads them is refused: what the
    // library would make of it is then not known, and a guess here could let a fallen-back answer through.
    public static Result<IReadOnlySet<string>, SourceReadError> NamedIn(string file, string group)
    {
        var read = BoundedFile.Read(file, MostBytes);
        if (read.IsFailure)
        {
            return read.Error;
        }

        var bytes = read.Value.AsSpan();
        if (bytes.Contains((byte)0))
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "It holds a byte that is no text.");
        }

        if (bytes.Length > 0 && bytes[^1] != (byte)'\n')
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "Its last line has no end, and a file written whole has one.");
        }

        var named = new HashSet<string>(StringComparer.Ordinal);
        while (bytes.Length > 0)
        {
            var ends = bytes.IndexOf((byte)'\n');
            var line = bytes[..ends];
            bytes = bytes[(ends + 1)..];
            if (line.Length > LongestLine)
            {
                return new SourceReadError(ReadFault.NotAPlainValue, $"It holds a line longer than the {LongestLine} bytes that macOS reads as one line.");
            }

            if (line.Length == 0 || line[0] == (byte)'#')
            {
                continue;
            }

            string text;
            try
            {
                text = ExactText.GetString(line);
            }
            catch (DecoderFallbackException)
            {
                return new SourceReadError(ReadFault.NotAPlainValue, "It holds a line that is not text.");
            }

            // Name, password, number, members. The members are every part from the fourth on.
            var parts = text.Split(':');
            if (parts.Length < 4 || !string.Equals(Bare(parts[0]), group, StringComparison.Ordinal))
            {
                continue;
            }

            foreach (var member in parts.Skip(3).SelectMany(part => part.Split(',')).Select(Bare))
            {
                if (member.Length > 0)
                {
                    named.Add(member);
                }
            }
        }

        return named;
    }

    // The library passes over spaces and tabs around a part, and over nothing else.
    private static string Bare(string part) => part.Trim(' ', '\t');
}
