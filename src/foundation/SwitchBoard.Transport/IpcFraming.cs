using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Unicode;
using SwitchBoard.Kernel;

namespace SwitchBoard.Transport;

/// <summary>
/// Bounded 4-byte big-endian length-prefixed UTF-8 JSON encoder and fail-closed decoder.
/// </summary>
// SECURITY INVARIANT: INV-IPC-BOUNDED
// Validates frame bounds, exact framing length, strict UTF-8, duplicate-free JSON,
// ProtocolVersion == 1, and per-socket command allowlists before accepting any frame.
public static class IpcFraming
{
    public static Result<byte[]> EncodeRequest(IpcRequestFrame frame, IpcSocketKind socket)
    {
        ArgumentNullException.ThrowIfNull(frame);

        if (!Enum.IsDefined(socket))
        {
            return new ProtocolViolationError("Unknown IPC socket kind.");
        }

        if (frame.ProtocolVersion != IpcSocketPolicy.ProtocolVersion)
        {
            return new ProtocolViolationError($"Unsupported protocol version {frame.ProtocolVersion}.");
        }

        if (!IpcSocketPolicy.IsAllowed(socket, frame.Command))
        {
            return new ForbiddenError($"Command {frame.Command} is not allowed on {socket}.");
        }

        if (!IsValidRequestId(frame.RequestId))
        {
            return new InvalidValueError("RequestId must be 1..128 visible non-control characters.", nameof(frame.RequestId));
        }

        var payload = JsonSerializer.SerializeToUtf8Bytes(frame, IpcJsonContext.Default.IpcRequestFrame);
        return WrapWithLengthPrefix(payload, socket);
    }

    public static Result<byte[]> EncodeResponse(IpcResponseFrame frame, IpcSocketKind socket)
    {
        ArgumentNullException.ThrowIfNull(frame);

        if (!Enum.IsDefined(socket))
        {
            return new ProtocolViolationError("Unknown IPC socket kind.");
        }

        if (frame.ProtocolVersion != IpcSocketPolicy.ProtocolVersion)
        {
            return new ProtocolViolationError($"Unsupported protocol version {frame.ProtocolVersion}.");
        }

        if (!IsValidRequestId(frame.RequestId))
        {
            return new InvalidValueError("RequestId must be 1..128 visible non-control characters.", nameof(frame.RequestId));
        }

        if (!frame.Ok && frame.Error is null)
        {
            return new InvalidValueError("Failed response frames must include an Error.", nameof(frame.Error));
        }

        var payload = JsonSerializer.SerializeToUtf8Bytes(frame, IpcJsonContext.Default.IpcResponseFrame);
        return WrapWithLengthPrefix(payload, socket);
    }

    public static Result<int> ReadPayloadLength(ReadOnlySpan<byte> header, IpcSocketKind socket)
    {
        if (!Enum.IsDefined(socket))
        {
            return new ProtocolViolationError("Unknown IPC socket kind.");
        }

        if (header.Length < IpcSocketPolicy.FrameHeaderBytes)
        {
            return new ProtocolViolationError("Truncated IPC frame header.");
        }

        var rawLength = BinaryPrimitives.ReadUInt32BigEndian(header[..IpcSocketPolicy.FrameHeaderBytes]);
        var maxBytes = (uint)IpcSocketPolicy.MaxFrameBytes(socket);
        if (rawLength == 0 || rawLength > maxBytes)
        {
            return new ProtocolViolationError($"IPC payload length {rawLength} is outside 1..{maxBytes} bytes for {socket}.");
        }

        return (int)rawLength;
    }

    public static Result<IpcRequestFrame> DecodeRequest(ReadOnlySpan<byte> frameBytes, IpcSocketKind socket)
    {
        var lengthResult = ReadPayloadLength(frameBytes, socket);
        if (lengthResult.TryGetError(out var lengthError))
        {
            return lengthError;
        }

        var expectedLength = lengthResult.Value;
        var actualPayloadLength = frameBytes.Length - IpcSocketPolicy.FrameHeaderBytes;
        if (actualPayloadLength != expectedLength)
        {
            return new ProtocolViolationError(
                $"IPC frame payload length mismatch: header declared {expectedLength} bytes, received {actualPayloadLength}.");
        }

        return DecodeRequestPayload(frameBytes[IpcSocketPolicy.FrameHeaderBytes..], socket);
    }

    public static Result<IpcRequestFrame> DecodeRequestPayload(ReadOnlySpan<byte> payload, IpcSocketKind socket)
    {
        if (!Enum.IsDefined(socket))
        {
            return new ProtocolViolationError("Unknown IPC socket kind.");
        }

        var maxBytes = IpcSocketPolicy.MaxFrameBytes(socket);
        if (payload.Length == 0 || payload.Length > maxBytes)
        {
            return new ProtocolViolationError($"IPC payload length {payload.Length} is outside 1..{maxBytes} bytes for {socket}.");
        }

        if (ValidateStrictUtf8JsonObject(payload).TryGetError(out var jsonError))
        {
            return jsonError;
        }

        IpcRequestFrame? frame;
        try
        {
            frame = JsonSerializer.Deserialize(payload, IpcJsonContext.Default.IpcRequestFrame);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new ProtocolViolationError("Malformed IPC request JSON.");
        }

        if (frame is null)
        {
            return new ProtocolViolationError("Empty IPC request frame.");
        }

        if (frame.ProtocolVersion != IpcSocketPolicy.ProtocolVersion)
        {
            return new ProtocolViolationError($"Unsupported protocol version {frame.ProtocolVersion}.");
        }

        if (!Enum.IsDefined(frame.Command))
        {
            return new ProtocolViolationError("Unknown IPC command.");
        }

        if (!IpcSocketPolicy.IsAllowed(socket, frame.Command))
        {
            return new ForbiddenError($"Command {frame.Command} is not allowed on {socket}.");
        }

        if (!IsValidRequestId(frame.RequestId))
        {
            return new ProtocolViolationError("Invalid or missing RequestId.");
        }

        return frame;
    }

    public static Result<IpcResponseFrame> DecodeResponse(ReadOnlySpan<byte> frameBytes, IpcSocketKind socket)
    {
        var lengthResult = ReadPayloadLength(frameBytes, socket);
        if (lengthResult.TryGetError(out var lengthError))
        {
            return lengthError;
        }

        var expectedLength = lengthResult.Value;
        var actualPayloadLength = frameBytes.Length - IpcSocketPolicy.FrameHeaderBytes;
        if (actualPayloadLength != expectedLength)
        {
            return new ProtocolViolationError(
                $"IPC frame payload length mismatch: header declared {expectedLength} bytes, received {actualPayloadLength}.");
        }

        return DecodeResponsePayload(frameBytes[IpcSocketPolicy.FrameHeaderBytes..], socket);
    }

    public static Result<IpcResponseFrame> DecodeResponsePayload(ReadOnlySpan<byte> payload, IpcSocketKind socket)
    {
        if (!Enum.IsDefined(socket))
        {
            return new ProtocolViolationError("Unknown IPC socket kind.");
        }

        var maxBytes = IpcSocketPolicy.MaxFrameBytes(socket);
        if (payload.Length == 0 || payload.Length > maxBytes)
        {
            return new ProtocolViolationError($"IPC payload length {payload.Length} is outside 1..{maxBytes} bytes for {socket}.");
        }

        if (ValidateStrictUtf8JsonObject(payload).TryGetError(out var jsonError))
        {
            return jsonError;
        }

        IpcResponseFrame? frame;
        try
        {
            frame = JsonSerializer.Deserialize(payload, IpcJsonContext.Default.IpcResponseFrame);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new ProtocolViolationError("Malformed IPC response JSON.");
        }

        if (frame is null)
        {
            return new ProtocolViolationError("Empty IPC response frame.");
        }

        if (frame.ProtocolVersion != IpcSocketPolicy.ProtocolVersion)
        {
            return new ProtocolViolationError($"Unsupported protocol version {frame.ProtocolVersion}.");
        }

        if (!IsValidRequestId(frame.RequestId))
        {
            return new ProtocolViolationError("Invalid or missing RequestId.");
        }

        if (!frame.Ok && frame.Error is null)
        {
            return new ProtocolViolationError("Failed response frame omitted Error.");
        }

        return frame;
    }

    private static Result<byte[]> WrapWithLengthPrefix(byte[] payload, IpcSocketKind socket)
    {
        var maxBytes = IpcSocketPolicy.MaxFrameBytes(socket);
        if (payload.Length > maxBytes)
        {
            return new ProtocolViolationError($"Encoded IPC payload ({payload.Length} bytes) exceeds limit ({maxBytes} bytes) for {socket}.");
        }

        var framed = new byte[IpcSocketPolicy.FrameHeaderBytes + payload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, IpcSocketPolicy.FrameHeaderBytes), (uint)payload.Length);
        payload.CopyTo(framed.AsSpan(IpcSocketPolicy.FrameHeaderBytes));
        return framed;
    }

    private static UnitResult ValidateStrictUtf8JsonObject(ReadOnlySpan<byte> payload)
    {
        if (!Utf8.IsValid(payload))
        {
            return new ProtocolViolationError("IPC payload contains invalid UTF-8 bytes.");
        }

        try
        {
            var reader = new Utf8JsonReader(payload, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 32,
            });

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return new ProtocolViolationError("IPC payload must be a JSON object.");
            }

            if (!CheckNoDuplicateKeysInObject(ref reader))
            {
                return new ProtocolViolationError("IPC payload contains duplicate JSON property names.");
            }

            if (reader.Read())
            {
                return new ProtocolViolationError("IPC payload contains trailing data after root JSON object.");
            }

            return UnitResult.Success();
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new ProtocolViolationError("IPC payload is not valid JSON.");
        }
    }

    private static bool CheckNoDuplicateKeysInObject(ref Utf8JsonReader reader)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                return true;
            }

            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                return false;
            }

            var name = reader.GetString() ?? string.Empty;
            if (!seen.Add(name))
            {
                return false;
            }

            if (!reader.Read())
            {
                return false;
            }

            if (!CheckValue(ref reader))
            {
                return false;
            }
        }

        return false;
    }

    private static bool CheckNoDuplicateKeysInArray(ref Utf8JsonReader reader)
    {
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
                return true;
            }

            if (!CheckValue(ref reader))
            {
                return false;
            }
        }

        return false;
    }

    private static bool CheckValue(ref Utf8JsonReader reader) => reader.TokenType switch
    {
        JsonTokenType.StartObject => CheckNoDuplicateKeysInObject(ref reader),
        JsonTokenType.StartArray => CheckNoDuplicateKeysInArray(ref reader),
        JsonTokenType.String => ValidateStringScalar(ref reader),
        _ => true,
    };

    private static bool ValidateStringScalar(ref Utf8JsonReader reader)
    {
        _ = reader.GetString();
        return true;
    }

    private static bool IsValidRequestId(string? requestId)
    {
        if (string.IsNullOrWhiteSpace(requestId) || requestId.Length > IpcSocketPolicy.MaxRequestIdLength)
        {
            return false;
        }

        foreach (var ch in requestId)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch))
            {
                return false;
            }
        }

        return true;
    }
}
