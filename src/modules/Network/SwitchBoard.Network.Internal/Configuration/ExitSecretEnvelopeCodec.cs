using System.Buffers;
using System.Text;
using System.Text.Json;
using SwitchBoard.Kernel;
using SwitchBoard.Network.Contracts.Configuration;
using SwitchBoard.Network.Domain.Configuration;

namespace SwitchBoard.Network.Internal.Configuration;

/// <summary>
/// Closed, versioned JSON envelope codec for <see cref="ExitSecretMaterial"/> stored in the isolated
/// secret table and delivered over private Daemon-to-Root IPC.
/// </summary>
// SECURITY INVARIANT: INV-SECRETS-ISOLATED
// Enforces an explicit schemaVersion and closed protocol-specific field set without ever echoing secret bytes.
public static class ExitSecretEnvelopeCodec
{
    public const int CurrentSchemaVersion = 1;
    public const int MaxPayloadBytes = 16_384;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly JsonDocumentOptions ParseOptions = new()
    {
        AllowDuplicateProperties = false,
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 4,
    };

    public static string PrimaryPropertyNameFor(ExitProtocol protocol) => protocol switch
    {
        ExitProtocol.VMess or ExitProtocol.VLess or ExitProtocol.Tuic => "uuid",
        ExitProtocol.WireGuard => "privateKey",
        ExitProtocol.Shadowsocks or ExitProtocol.Trojan or ExitProtocol.Hysteria2
            or ExitProtocol.Socks5 or ExitProtocol.Http => "password",
        _ => throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unsupported exit protocol."),
    };

    public static string Encode(ExitSecretMaterial material)
    {
        ArgumentNullException.ThrowIfNull(material);

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", CurrentSchemaVersion);
            writer.WriteString(PrimaryPropertyNameFor(material.Protocol), material.Primary);
            if (material.PreSharedKey is not null)
            {
                writer.WriteString("preSharedKey", material.PreSharedKey);
            }

            writer.WriteEndObject();
        }

        if (buffer.WrittenCount > MaxPayloadBytes)
        {
            throw new InvalidDataException("Encoded exit credential envelope exceeds size limit.");
        }

        return StrictUtf8.GetString(buffer.WrittenSpan);
    }

    public static Result<ExitSecretMaterial> Decode(ExitProtocol protocol, string? payloadJson)
    {
        if (!Enum.IsDefined(protocol))
        {
            return new InvalidValueError("Unsupported exit protocol.", nameof(protocol));
        }

        if (string.IsNullOrEmpty(payloadJson))
        {
            return new InvalidValueError("Exit credential envelope must not be empty.", nameof(payloadJson));
        }

        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(payloadJson);
        }
        catch (EncoderFallbackException)
        {
            return new InvalidValueError("Exit credential envelope contains invalid UTF-16 surrogates.", nameof(payloadJson));
        }

        if (utf8.Length > MaxPayloadBytes)
        {
            return new InvalidValueError("Exit credential envelope exceeds maximum size.", nameof(payloadJson));
        }

        try
        {
            using var document = JsonDocument.Parse(utf8, ParseOptions);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new InvalidValueError("Exit credential envelope must be a JSON object.", nameof(payloadJson));
            }

            var expectedPrimary = PrimaryPropertyNameFor(protocol);
            int? schemaVersion = null;
            string? primary = null;
            string? preSharedKey = null;

            foreach (var property in document.RootElement.EnumerateObject())
            {
                if (string.Equals(property.Name, "schemaVersion", StringComparison.Ordinal))
                {
                    if (property.Value.ValueKind != JsonValueKind.Number
                        || !property.Value.TryGetInt32(out var version))
                    {
                        return new InvalidValueError("Exit credential envelope schemaVersion must be an integer.");
                    }

                    schemaVersion = version;
                }
                else if (string.Equals(property.Name, expectedPrimary, StringComparison.Ordinal))
                {
                    if (property.Value.ValueKind != JsonValueKind.String)
                    {
                        return new InvalidValueError($"Exit credential field '{expectedPrimary}' must be a string.");
                    }

                    primary = property.Value.GetString();
                }
                else if (protocol == ExitProtocol.WireGuard
                    && string.Equals(property.Name, "preSharedKey", StringComparison.Ordinal))
                {
                    if (property.Value.ValueKind != JsonValueKind.String)
                    {
                        return new InvalidValueError("WireGuard exit credential field 'preSharedKey' must be a string.");
                    }

                    preSharedKey = property.Value.GetString();
                }
                else
                {
                    return new InvalidValueError("Exit credential envelope contains an unsupported field for this protocol.");
                }
            }

            if (schemaVersion != CurrentSchemaVersion)
            {
                return new InvalidValueError(
                    $"Exit credential envelope requires schemaVersion {CurrentSchemaVersion}.");
            }

            if (primary is null)
            {
                return new InvalidValueError($"Exit credential envelope is missing required field '{expectedPrimary}'.");
            }

            return ExitSecretMaterial.Create(protocol, primary, preSharedKey);
        }
        catch (JsonException)
        {
            return new InvalidValueError("Exit credential envelope must be valid closed JSON.", nameof(payloadJson));
        }
        finally
        {
            Array.Clear(utf8);
        }
    }
}
