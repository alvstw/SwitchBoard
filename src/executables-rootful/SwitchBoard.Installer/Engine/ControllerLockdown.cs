using System.Text;

namespace SwitchBoard.Installer.Engine;

/// <summary>What closing the engine's controller did to a configuration, and what the controller used to be.</summary>
/// <param name="Text">The configuration with the controller's settings switched off and nothing else changed.</param>
/// <param name="ClosedLines">The original lines that were switched off, for the operator to review.</param>
/// <param name="TcpController">The address the configuration used to open, if any.</param>
/// <param name="Secret">The secret the controller used to demand, if any. Needed once, to read the baseline.</param>
/// <param name="UiDirectory">The engine UI directory the configuration names, which is kept.</param>
public sealed record ControllerLockdownResult(
    string Text,
    IReadOnlyList<string> ClosedLines,
    string? TcpController,
    string? Secret,
    string? UiDirectory);

/// <summary>
/// Takes ownership of the engine's controller settings. SwitchBoard, not the configuration file, decides how the
/// controller is reachable: it is given a Unix socket on the engine's command line, so every setting by which
/// the file could open another way in is switched off here.
/// </summary>
/// <remarks>
/// The configuration is the owner's working reference, so this never parses and re-writes it. It works on the
/// text, line by line: a setting is switched off by turning its line into a comment, and every other byte,
/// including comments, order, quoting, and line endings, is left exactly as it was. If the file is written in a
/// way that makes that unsafe, it refuses rather than guesses.
/// </remarks>
public static class ControllerLockdown
{
    public const string Marker = "# [switchboard: controller closed] ";

    private const string ControllerKey = "external-controller";
    private const char ByteOrderMark = (char)0xFEFF;
    private const char NextLine = (char)0x85;
    private const char LineSeparator = (char)0x2028;
    private const char ParagraphSeparator = (char)0x2029;

    // SECURITY INVARIANT: these are all the top-level settings through which the engine's configuration can make
    // the controller reachable or decide who may use it. The engine UI directory is not among them: the files
    // are served only through whatever controller exists, which after this is the Unix socket alone.
    internal static readonly string[] OwnedKeys =
    [
        ControllerKey,
        "external-controller-tls",
        "external-controller-unix",
        "external-controller-pipe",
        "external-controller-cors",
        "external-doh-server",
        "external-ui-url",
        "secret",
    ];

    public static ControllerLockdownResult Apply(string configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        // A byte order mark is not part of the first setting's name. It stays where it was.
        var start = configuration.StartsWith(ByteOrderMark) ? 1 : 0;
        var lines = configuration[start..].Split('\n');
        RefuseUnusualLayout(configuration, lines);

        var output = new StringBuilder(configuration.Length + 256).Append(configuration, 0, start);
        var closed = new List<string>();
        string? tcpController = null;
        string? secret = null;
        string? uiDirectory = null;
        var closing = false;

        var seenSetting = false;

        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index];
            var content = line.TrimEnd('\r');

            if (IsTopLevel(content) && IsListEntry(content))
            {
                // A list entry in the first column belongs to the setting above it: YAML lets a list sit at its
                // own setting's indentation, and many configurations write "rules:" and "proxies:" that way. Such
                // a line can never begin a setting of its own, whatever it contains. Without a setting above it
                // the whole document is a list, which no engine configuration is.
                if (!seenSetting)
                {
                    throw new ControllerLockdownException("The configuration is a list, not a set of settings.");
                }
            }
            else if (IsTopLevel(content))
            {
                Refuse(content);

                var key = TopLevelKey(content)!;
                seenSetting = true;
                closing = IsOwned(key);
                if (Is(key, ControllerKey))
                {
                    tcpController = Unquoted(content, "The controller's address") ?? tcpController;
                }
                else if (Is(key, "secret"))
                {
                    secret = Unquoted(content, "The controller's secret") ?? secret;
                }
                else if (key == "external-ui")
                {
                    uiDirectory = ScalarValue(content);
                }
            }

            // SECURITY INVARIANT: an owned setting is switched off whole: its own line and every line that belongs
            // to it, down to the next setting. Only a new setting ends it. A comment in the first column does
            // not, and neither does a list entry there: both can sit in the middle of a setting's value, and
            // leaving the rest of that value behind would attach it to whatever setting came before.
            // Blank lines and first-column comments are left as they are; they mean nothing either way.
            var meaningless = content.Trim().Length == 0 || content[0] == '#';
            if (closing && !meaningless)
            {
                closed.Add(content);
                output.Append(Marker);
            }

            output.Append(line);
            if (index < lines.Length - 1)
            {
                output.Append('\n');
            }
        }

        return new ControllerLockdownResult(output.ToString(), closed, tcpController, secret, uiDirectory);
    }

    /// <summary>
    /// Whether a configuration still opens a controller of its own, or cannot be shown not to. True means the
    /// lockdown is not in effect.
    /// </summary>
    public static bool OpensController(string configuration)
    {
        try
        {
            return Apply(configuration).ClosedLines.Count > 0;
        }
        catch (ControllerLockdownException)
        {
            return true;
        }
    }

    /// <summary>
    /// The TCP address a closed configuration used to open, read back from the line that was switched off. The
    /// adopted file is its own record of what the controller was.
    /// </summary>
    public static string? FormerTcpController(string closedConfiguration)
    {
        ArgumentNullException.ThrowIfNull(closedConfiguration);

        string? former = null;
        foreach (var line in closedConfiguration.TrimStart(ByteOrderMark).Split('\n'))
        {
            var content = line.TrimEnd('\r');
            if (!content.StartsWith(Marker, StringComparison.Ordinal))
            {
                continue;
            }

            var original = content[Marker.Length..];
            if (IsTopLevel(original) && TopLevelKey(original) is { } key && Is(key, ControllerKey) && ScalarValue(original) is { Length: > 0 } address)
            {
                former = address;
            }
        }

        return former;
    }

    private static bool IsTopLevel(string line) =>
        line.Length > 0 && !char.IsWhiteSpace(line[0]) && line[0] != '#';

    /// <summary>A line that is one entry of a list: a dash on its own, or a dash followed by a space.</summary>
    private static bool IsListEntry(string line) =>
        line == "-" || line.StartsWith("- ", StringComparison.Ordinal) || line.StartsWith("-\t", StringComparison.Ordinal);

    // The engine reads setting names exactly as written. Names are matched here without regard to case, so a
    // misspelt one is switched off as well rather than left for a later version of the engine to honour.
    private static bool Is(string key, string name) => string.Equals(key, name, StringComparison.OrdinalIgnoreCase);

    private static bool IsOwned(string key) => OwnedKeys.Contains(key, StringComparer.OrdinalIgnoreCase);

    // Layouts under which "a line in the first column" does not mean "a top-level setting". Under any of them a
    // controller setting could be missed, so the file is refused instead.
    private static void RefuseUnusualLayout(string configuration, string[] lines)
    {
        for (var index = 0; index < configuration.Length; index++)
        {
            var character = configuration[index];
            var loneCarriageReturn = character == '\r' && (index + 1 == configuration.Length || configuration[index + 1] != '\n');
            if (loneCarriageReturn || character is NextLine or LineSeparator or ParagraphSeparator)
            {
                throw new ControllerLockdownException("The configuration breaks lines with something other than a line feed. Its settings cannot be told apart line by line.");
            }
        }

        var first = lines.Select(line => line.TrimEnd('\r')).FirstOrDefault(line => line.Trim().Length > 0 && line.TrimStart()[0] != '#');
        if (first is not null && char.IsWhiteSpace(first[0]))
        {
            throw new ControllerLockdownException("The configuration's top level is indented. Its settings do not start in the first column, so they cannot be told from nested ones.");
        }
    }

    // Shapes in which a setting could exist without appearing as a plain "key:" line in the first column. Under
    // any of them, switching lines off could miss a controller setting, so the file is refused instead.
    private static void Refuse(string line)
    {
        if (line.StartsWith('{') || line.StartsWith('['))
        {
            throw new ControllerLockdownException("The configuration is written as one inline map or list. Its controller settings cannot be switched off line by line.");
        }

        if (line.StartsWith("<<", StringComparison.Ordinal))
        {
            throw new ControllerLockdownException("The configuration merges another map into its top level. A controller setting could arrive through that merge.");
        }

        if (line.StartsWith("---", StringComparison.Ordinal) || line.StartsWith("...", StringComparison.Ordinal))
        {
            throw new ControllerLockdownException("The configuration contains a document marker. Only a single plain document can be handled.");
        }

        if (line.StartsWith('?') || line.StartsWith('!') || line.StartsWith('&') || line.StartsWith('*'))
        {
            throw new ControllerLockdownException("The configuration uses an explicit key, tag, anchor, or alias at its top level.");
        }

        if (TopLevelKey(line) is null)
        {
            throw new ControllerLockdownException($"A top-level line is not a plain setting and cannot be classified: '{Truncate(line)}'.");
        }
    }

    private static string? TopLevelKey(string line)
    {
        var colon = line.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || (colon < line.Length - 1 && !char.IsWhiteSpace(line[colon + 1])))
        {
            return null;
        }

        var key = line[..colon].Trim();
        if (key.Length >= 2 && ((key[0] == '"' && key[^1] == '"') || (key[0] == '\'' && key[^1] == '\'')))
        {
            key = key[1..^1];
        }

        return key.Length > 0 && key.All(character => char.IsAsciiLetterOrDigit(character) || character is '-' or '_' or '.') ? key : null;
    }

    /// <summary>
    /// The value of a setting SwitchBoard needs to know, or null when the setting is empty. A value that is
    /// there but not written as one plain or quoted word is refused, because what it says cannot be read.
    /// </summary>
    private static string? Unquoted(string line, string what)
    {
        var written = line[(line.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim();
        if (written.Length == 0 || written[0] == '#')
        {
            return null;
        }

        return ScalarValue(line) switch
        {
            null => throw new ControllerLockdownException($"{what} is written in a way that cannot be read as one plain value."),
            { Length: 0 } => null,
            var value => value,
        };
    }

    /// <summary>The value of a one-line setting, without quotes or a trailing comment; null when it is not that simple.</summary>
    private static string? ScalarValue(string line)
    {
        var value = line[(line.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim();
        if (value.Length == 0)
        {
            return null;
        }

        if (value[0] is '"' or '\'')
        {
            var end = value.IndexOf(value[0], 1);
            return end > 0 ? value[1..end] : null;
        }

        var comment = value.IndexOf(" #", StringComparison.Ordinal);
        value = (comment >= 0 ? value[..comment] : value).Trim();
        return value.Length == 0 || value[0] is '|' or '>' or '{' or '[' or '&' or '*' or '!' or '#' ? null : value;
    }

    private static string Truncate(string text) => text.Length <= 60 ? text : text[..60] + "...";
}

public sealed class ControllerLockdownException(string message) : Exception(message);
