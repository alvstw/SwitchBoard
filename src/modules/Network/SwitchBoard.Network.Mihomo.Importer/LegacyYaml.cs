using System.Globalization;
using System.Text;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;

namespace SwitchBoard.Network.Mihomo.Importer;

/// <summary>Single-document import grammar. Nodes never format their contents, even on failure.</summary>
internal sealed class LegacyYamlNode(int line)
{
    public int Line { get; } = line;
    public string? Scalar { get; init; }
    public Dictionary<string, LegacyYamlNode>? Map { get; init; }
    public List<LegacyYamlNode>? Items { get; init; }
}

/// <summary>
/// Reads one physical line at a time. Block and flow collections share a depth and allocation budget.
/// No scalar continuation, object construction, references, implicit typing or expansion.
/// </summary>
internal ref struct LegacyYaml
{
    private const int MaxDepth = 16;
    private const int MaxNodes = 100_000;
    private ReadOnlySpan<char> _remaining;
    private ReadOnlySpan<char> _text;
    private int _line;
    private int _indent;
    private int _nodes;
    private InvalidValueError? _error;

    public static Result<LegacyYamlNode> Parse(string? input)
    {
        // SECURITY INVARIANT: INV-ROOT-CLOSED-CONFIG
        // Bound work before tokenization, including ignored fields and comments. Count mapping keys too.
        if (string.IsNullOrEmpty(input) || input.Length > NetworkLimits.MaxCompiledConfigBytes
            || Encoding.UTF8.GetByteCount(input) > NetworkLimits.MaxCompiledConfigBytes)
        {
            return new InvalidValueError("Expected a non-empty YAML document of at most 4 MiB.");
        }

        var yaml = new LegacyYaml { _remaining = input };
        yaml.Advance();
        var root = yaml.ReadBlock(0);
        if (yaml._error is { } error)
        {
            return error;
        }

        if (root?.Map is null || !yaml._text.IsEmpty)
        {
            return new InvalidValueError($"Expected one YAML mapping at line {yaml._line}.");
        }

        return root;
    }

    private static bool Forbidden(char c) => char.GetUnicodeCategory(c) is
        UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate
        or UnicodeCategory.PrivateUse or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;

    private LegacyYamlNode? Fail(string message)
    {
        _error ??= new InvalidValueError($"Line {_line}: {message}");
        return null;
    }

    private void Advance()
    {
        _text = default;
        while (!_remaining.IsEmpty)
        {
            _line++;
            var end = _remaining.IndexOf('\n');
            var line = end < 0 ? _remaining : _remaining[..end];
            _remaining = end < 0 ? default : _remaining[(end + 1)..];
            if (end >= 0 && line.EndsWith("\r"))
            {
                line = line[..^1];
            }

            foreach (var c in line)
            {
                if (Forbidden(c))
                {
                    Fail("Disallowed character in YAML.");
                    return;
                }
            }

            _text = line.TrimStart(' ');
            _indent = line.Length - _text.Length;
            if (!_text.IsEmpty && _text[0] != '#')
            {
                return;
            }

            _text = default;
        }
    }

    private bool Consume(char c)
    {
        if (_text.IsEmpty || _text[0] != c)
        {
            return false;
        }

        _text = _text[1..];
        return true;
    }

    private bool IsItem => _text is "-" || _text.StartsWith("- ");
    private bool EndOfLine => _text.IsEmpty || _text[0] == '#';

    private bool Reserve(int depth)
    {
        if (depth > MaxDepth || ++_nodes > MaxNodes)
        {
            Fail("YAML exceeds the depth or node limit.");
            return false;
        }

        return true;
    }

    private LegacyYamlNode? ReadBlock(int depth)
    {
        if (EndOfLine || !Reserve(depth))
        {
            return null;
        }

        var line = _line;
        var indent = _indent;
        if (IsItem)
        {
            var items = new List<LegacyYamlNode>();
            while (_indent == indent && IsItem)
            {
                var width = _text.Length;
                _text = _text[1..].TrimStart(' ');
                _indent += width - _text.Length;
                if (EndOfLine)
                {
                    Advance();
                    if (_text.IsEmpty || _indent <= indent)
                    {
                        return Fail("Expected an indented sequence item.");
                    }
                }

                if (ReadBlock(depth + 1) is not { } item)
                {
                    return null;
                }

                items.Add(item);
            }

            return new(line) { Items = items };
        }

        if (_text[0] is '[' or '{')
        {
            return FinishLine(ReadCollection(depth));
        }

        var first = ReadScalar(flow: false, key: true);
        if (first is null)
        {
            return Fail("Unsupported YAML syntax or invalid scalar.");
        }

        if (!_text.TrimStart(' ').StartsWith(":"))
        {
            return FinishLine(new(line) { Scalar = first });
        }

        _text = _text.TrimStart(' ');
        var map = new Dictionary<string, LegacyYamlNode>(StringComparer.Ordinal);
        string? key = first;
        while (true)
        {
            if (!Reserve(depth + 1) || string.IsNullOrWhiteSpace(key) || key == "<<"
                || !Consume(':') || (!_text.IsEmpty && _text[0] != ' '))
            {
                return Fail("Invalid mapping key or separator.");
            }

            var keyLine = _line;
            _text = _text.TrimStart(' ');
            LegacyYamlNode? value;
            if (EndOfLine)
            {
                Advance();
                // A block sequence may be flush with its parent key.
                if (!_text.IsEmpty && (_indent > indent || (_indent == indent && IsItem)))
                {
                    value = ReadBlock(depth + 1);
                }
                else
                {
                    // Preserve an explicit null for stripped keys. Typed readers refuse nulls.
                    value = Reserve(depth + 1) ? new(keyLine) : null;
                }
            }
            else
            {
                value = FinishLine(ReadInline(depth + 1, flow: false));
            }

            if (value is null || _error is not null)
            {
                return null;
            }

            if (!map.TryAdd(key, value))
            {
                return Fail($"Duplicate mapping key from line {keyLine}.");
            }

            if (_text.IsEmpty || _indent < indent)
            {
                break;
            }

            if (_indent != indent || IsItem)
            {
                return Fail("Unexpected indentation or sequence.");
            }

            key = ReadScalar(flow: false, key: true);
            _text = _text.TrimStart(' ');
        }

        return new(line) { Map = map };
    }

    private LegacyYamlNode? FinishLine(LegacyYamlNode? value)
    {
        if (_text.StartsWith("#"))
        {
            return Fail("A comment must be separated from the preceding value.");
        }

        _text = _text.TrimStart(' ');
        if (value is null || !EndOfLine)
        {
            return Fail("Invalid value or trailing YAML syntax.");
        }

        Advance();
        return value;
    }

    private LegacyYamlNode? ReadInline(int depth, bool flow)
    {
        if (EndOfLine || !Reserve(depth))
        {
            return null;
        }

        if (_text[0] is '[' or '{')
        {
            return ReadCollection(depth);
        }

        var scalar = ReadScalar(flow, key: false);
        return scalar is null ? Fail("Unsupported YAML syntax or invalid scalar.") : new(_line) { Scalar = scalar };
    }

    private LegacyYamlNode? ReadCollection(int depth)
    {
        var mapping = Consume('{');
        if (!mapping)
        {
            Consume('[');
        }

        var end = mapping ? '}' : ']';
        var node = mapping
            ? new LegacyYamlNode(_line) { Map = new(StringComparer.Ordinal) }
            : new LegacyYamlNode(_line) { Items = [] };
        _text = _text.TrimStart(' ');
        while (!Consume(end))
        {
            if (node.Map is { } map)
            {
                var key = ReadScalar(flow: true, key: true);
                _text = _text.TrimStart(' ');
                if (!Reserve(depth + 1) || string.IsNullOrWhiteSpace(key) || key == "<<" || !Consume(':'))
                {
                    return Fail("Invalid flow mapping key.");
                }

                _text = _text.TrimStart(' ');
                var item = _text.StartsWith(",") || _text.StartsWith("}")
                    ? Reserve(depth + 1) ? new LegacyYamlNode(_line) : null
                    : ReadInline(depth + 1, flow: true);
                if (item is null || !map.TryAdd(key, item))
                {
                    return Fail("Missing value or duplicate flow mapping key.");
                }
            }
            else if (ReadInline(depth + 1, flow: true) is { } item)
            {
                node.Items!.Add(item);
            }
            else
            {
                return Fail("Invalid flow sequence item.");
            }

            _text = _text.TrimStart(' ');
            if (Consume(end))
            {
                break;
            }

            if (!Consume(','))
            {
                return Fail("Expected a comma or the end of a flow collection.");
            }

            _text = _text.TrimStart(' ');
        }

        return node;
    }

    private string? ReadScalar(bool flow, bool key)
    {
        if (EndOfLine || _text[0] is '&' or '*' or '!' or '|' or '>' or '%' or '?' or '@' or '\x60'
            or '[' or ']' or '{' or '}' or ',' || IsItem
            || _text is "---" or "..." || _text.StartsWith("--- ") || _text.StartsWith("... "))
        {
            return null;
        }

        if (_text[0] is '\'' or '"')
        {
            return ReadQuoted();
        }

        var i = 0;
        for (; i < _text.Length; i++)
        {
            var c = _text[i];
            if ((flow && c is ',' or ']' or '}') || (c == '#' && i > 0 && _text[i - 1] == ' '))
            {
                break;
            }

            if (flow && c is '[' or '{')
            {
                return null;
            }

            if (c == ':' && (i + 1 == _text.Length || _text[i + 1] == ' '
                || (flow && _text[i + 1] is ',' or ']' or '}' or '[' or '{')))
            {
                if (!key)
                {
                    return null;
                }

                break;
            }
        }

        var value = _text[..i].TrimEnd(' ');
        _text = _text[value.Length..];
        return value.IsEmpty ? null : value.ToString();
    }

    private string? ReadQuoted()
    {
        var quote = _text[0];
        _text = _text[1..];
        var value = new StringBuilder();
        while (!_text.IsEmpty)
        {
            var c = _text[0];
            _text = _text[1..];
            if (c == quote)
            {
                if (quote == '\'' && Consume('\''))
                {
                    value.Append(quote);
                    continue;
                }

                return value.ToString();
            }

            if (quote == '"' && c == '\\')
            {
                if (_text.IsEmpty)
                {
                    return null;
                }

                var escape = _text[0];
                _text = _text[1..];
                var digits = escape switch { 'x' => 2, 'u' => 4, 'U' => 8, _ => 0 };
                if (digits > 0)
                {
                    if (_text.Length < digits || !uint.TryParse(_text[..digits], NumberStyles.AllowHexSpecifier,
                            CultureInfo.InvariantCulture, out var code) || code > char.MaxValue)
                    {
                        return null;
                    }

                    _text = _text[digits..];
                    c = (char)code;
                }
                else
                {
                    c = escape switch
                    {
                        '\\' or '"' or '/' or ' ' => escape,
                        '_' => '\u00a0',
                        _ => '\0',
                    };
                }

                if (Forbidden(c))
                {
                    return null;
                }
            }

            value.Append(c);
        }

        return null;
    }
}
