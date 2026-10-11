using System.Text;
using System.Text.Json;
using CSharpFunctionalExtensions;
using SwitchBoard.Kernel.Results;

namespace SwitchBoard.Network.Mihomo.WebUi;

/// <summary>
/// The one change to the engine's running settings that the gateway relays: the routing mode, and nothing else.
/// It holds the body it was read from, and that body is what the engine is sent.
/// </summary>
// SECURITY INVARIANT: of the engine's running settings only the routing mode can be changed through the
// gateway. The same call of the controller also takes the settings that open a listener to the network, bind
// one to another address, change the interface, or take the tunnel away, and it applies every one it is sent.
// So the body is read whole, within a small bound, and relayed only when it is a JSON object whose single
// member is `mode` with one of the engine's three mode names. Any other member, a member named twice, a value
// that is not such a name, anything that is not an object, and anything that cannot be read is refused and
// never reaches the engine. The bytes relayed are the bytes that were checked: there is no second read.
internal sealed class EngineUiSettingsChange
{
    /// <summary>
    /// The longest change that is relayed, <c>{"mode":"global"}</c>, is seventeen bytes. The rest is room for
    /// the spaces and line ends a client's JSON writer may add.
    /// </summary>
    public const int MaxBodyBytes = 128;

    private static readonly JsonReaderOptions Strict = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 1,
    };

    private readonly byte[] _body;

    private EngineUiSettingsChange(byte[] body) => _body = body;

    /// <summary>
    /// The engine's own names for its routing modes. The engine reads them without regard to case, so that is
    /// how they are taken here: the engine UIs in use send them in lower case and with a capital.
    /// </summary>
    public static IReadOnlyList<string> ModeNames { get; } = ["rule", "global", "direct"];

    /// <summary>The number of bytes in the body, which is what the relayed request says its length is.</summary>
    public int Length => _body.Length;

    /// <summary>The body that was checked, to be sent to the engine in place of the request's own stream.</summary>
    public Stream OpenBody() => new MemoryStream(_body, writable: false);

    /// <summary>Reads a request's body whole and decides whether it is a change the gateway relays.</summary>
    /// <param name="body">The request's body.</param>
    /// <param name="declaredLength">The length the request states, or nothing when it states none.</param>
    /// <param name="cancellationToken">Ends the wait when the caller goes away.</param>
    public static async Task<Result<EngineUiSettingsChange, Error>> ReadAsync(Stream body, long? declaredLength, CancellationToken cancellationToken)
    {
        // A body of unstated length is not read at all: how much there is to read is known before the first byte.
        if (declaredLength is not (> 0 and <= MaxBodyBytes))
        {
            return new InvalidValueError($"A change to the engine's settings must state its length, and be at most {MaxBodyBytes} bytes.");
        }

        var read = new byte[(int)declaredLength];
        try
        {
            await body.ReadExactlyAsync(read, cancellationToken);
        }
        catch (IOException)
        {
            // The body ended early, arrived too slowly, or was not what its headers said.
            return new InvalidValueError("The body of a change to the engine's settings could not be read.");
        }

        return Create(read);
    }

    /// <summary>Decides whether a body is a change the gateway relays. The bytes given are the bytes kept.</summary>
    public static Result<EngineUiSettingsChange, Error> Create(byte[] body)
    {
        ArgumentNullException.ThrowIfNull(body);

        if (body.Length is 0 or > MaxBodyBytes)
        {
            return new InvalidValueError($"A change to the engine's settings must be between 1 and {MaxBodyBytes} bytes.");
        }

        return IsModeAlone(body)
            ? new EngineUiSettingsChange(body)
            : new InvalidValueError("Through the engine UI only the routing mode can be changed: a JSON object whose single member is \"mode\", with one of the engine's mode names.");
    }

    private static bool IsModeAlone(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body, isFinalBlock: true, new JsonReaderState(Strict));

            // The name and the value are taken as they are written. One that is written with an escape is
            // refused: what is relayed says "mode" and a mode name in plain letters, to any reader.
            return reader.Read() && reader.TokenType == JsonTokenType.StartObject
                && reader.Read() && reader.TokenType == JsonTokenType.PropertyName && !reader.ValueIsEscaped && reader.ValueSpan.SequenceEqual("mode"u8)
                && reader.Read() && reader.TokenType == JsonTokenType.String && !reader.ValueIsEscaped && IsModeName(reader.ValueSpan)

                // A second member, of any name, comes here as a name and not as the end of the object.
                && reader.Read() && reader.TokenType == JsonTokenType.EndObject

                // Anything after the object but white space is an error, which the reader throws.
                && !reader.Read();
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool IsModeName(ReadOnlySpan<byte> written)
    {
        foreach (var name in ModeNames)
        {
            // Letters of the basic alphabet only: nothing that merely becomes a mode name when its case is folded.
            if (Ascii.EqualsIgnoreCase(written, name))
            {
                return true;
            }
        }

        return false;
    }
}
