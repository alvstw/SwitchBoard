using System.Security.Cryptography;
using System.Text.Json;
using SwitchBoard.Kernel;

namespace SwitchBoard.Release;

public sealed class ReleaseSigningPublicKey
{
    private const int MaxDerBytes = 1024;
    private readonly byte[] _der;

    private ReleaseSigningPublicKey(string keyId, byte[] der)
    {
        KeyId = keyId;
        _der = der;
    }

    public string KeyId { get; }
    public byte[] SubjectPublicKeyInfoDer => _der.ToArray();

    internal static bool IsValidKeyId(string? keyId) =>
        keyId is { Length: >= 1 and <= 64 } && keyId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static bool IsP384(ECDsa key) =>
        key.KeySize == 384 && key.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP384.Oid.Value;

    public static Result<ReleaseSigningPublicKey> Create(string keyId, ReadOnlySpan<byte> spkiDer) =>
        CreateFromSpkiDer(keyId, spkiDer);

    public static Result<ReleaseSigningPublicKey> CreateFromPem(string keyId, string pem)
    {
        if (pem is not { Length: > 0 and <= 4096 })
        {
            return new InvalidValueError("The signing public key PEM is empty or too large.");
        }

        var text = pem.AsSpan().Trim();
        if (!PemEncoding.TryFind(text, out var fields) || text[fields.Location].Length != text.Length ||
            !text[fields.Label].SequenceEqual("PUBLIC KEY") || fields.DecodedDataLength > MaxDerBytes)
        {
            return new InvalidValueError("Expected exactly one PEM public key.");
        }

        Span<byte> der = stackalloc byte[MaxDerBytes];
        if (!Convert.TryFromBase64Chars(text[fields.Base64Data], der, out var written))
        {
            return new InvalidValueError("The signing public key encoding is invalid.");
        }

        return CreateFromSpkiDer(keyId, der[..written]);
    }

    public static Result<ReleaseSigningPublicKey> CreateFromSpkiDer(string keyId, ReadOnlySpan<byte> spkiDer)
    {
        if (!IsValidKeyId(keyId) || spkiDer.Length is 0 or > MaxDerBytes)
        {
            return new InvalidValueError("The signing key identifier or public key length is invalid.");
        }

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiDer, out var consumed);
            if (consumed != spkiDer.Length || !IsP384(key))
            {
                return new InvalidValueError("Expected one NIST P-384 signing public key.");
            }

            var der = key.ExportSubjectPublicKeyInfo();
            if (!spkiDer.SequenceEqual(der))
            {
                return new InvalidValueError("The signing public key must use canonical DER.");
            }

            return new ReleaseSigningPublicKey(keyId, der);
        }
        catch (Exception error) when (error is CryptographicException or ArgumentException or NotSupportedException)
        {
            return new InvalidValueError("The signing public key could not be imported as NIST P-384.");
        }
    }
}

public sealed class ReleaseTrustRing
{
    private ReleaseTrustRing(ReleaseSigningPublicKey activeKey, ReleaseSigningPublicKey? nextKey)
    {
        ActiveKey = activeKey;
        NextKey = nextKey;
    }

    public ReleaseSigningPublicKey ActiveKey { get; }
    public ReleaseSigningPublicKey? NextKey { get; }

    public static Result<ReleaseTrustRing> Create(ReleaseSigningPublicKey activeKey, ReleaseSigningPublicKey? nextKey = null)
    {
        if (activeKey is null || activeKey.KeyId == nextKey?.KeyId)
        {
            return new InvalidValueError("The trust ring requires an active key and distinct key identifiers.");
        }

        return new ReleaseTrustRing(activeKey, nextKey);
    }

    internal ReleaseSigningPublicKey? Find(string keyId) =>
        ActiveKey.KeyId == keyId ? ActiveKey : NextKey?.KeyId == keyId ? NextKey : null;
}

public static class ReleaseSignatureVerifier
{
    public const string ExpectedAlgorithm = "ECDSA-P384-SHA384";
    private const int MaxSignatureDocumentBytes = 4 * 1024;
    private const int SignatureBytes = 96;
    private const DSASignatureFormat SignatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Only a pinned key may authenticate the exact bytes parsed below.
    public static Result<BundleManifest> VerifyBundleManifest(ReadOnlySpan<byte> manifestUtf8Bytes,
        ReadOnlySpan<byte> signatureUtf8Bytes, ReleaseTrustRing trustRing)
    {
        var verified = VerifySignedSnapshot(manifestUtf8Bytes, signatureUtf8Bytes, trustRing);
        return verified.IsFailure ? verified.Error : BundleManifest.ParseAndValidate(verified.Value);
    }

    // SECURITY INVARIANT: INV-SIGNED-RELEASES. Only a pinned key may authenticate the exact bytes parsed below.
    public static Result<ChannelManifest> VerifyChannelManifest(ReadOnlySpan<byte> manifestUtf8Bytes,
        ReadOnlySpan<byte> signatureUtf8Bytes, ReleaseTrustRing trustRing)
    {
        var verified = VerifySignedSnapshot(manifestUtf8Bytes, signatureUtf8Bytes, trustRing);
        return verified.IsFailure ? verified.Error : ChannelManifest.ParseAndValidate(verified.Value);
    }

    private static Result<byte[]> VerifySignedSnapshot(ReadOnlySpan<byte> manifestUtf8Bytes,
        ReadOnlySpan<byte> signatureUtf8Bytes, ReleaseTrustRing trustRing)
    {
        if (manifestUtf8Bytes.Length is 0 or > BundleManifest.MaxBytes ||
            signatureUtf8Bytes.Length is 0 or > MaxSignatureDocumentBytes)
        {
            return new SecurityViolationError("The manifest or detached signature is empty or exceeds its size limit.");
        }

        if (!ReleaseJson.TryRead(signatureUtf8Bytes, ReleaseJsonContext.Default.ReleaseSignatureDocument, out var document) ||
            document.SchemaVersion != 1 || document.Algorithm != ExpectedAlgorithm)
        {
            return new SecurityViolationError("The detached release signature has an invalid format or algorithm.");
        }

        if (trustRing?.Find(document.KeyId) is not { } pinned)
        {
            return new SecurityViolationError("The release signing key is not trusted.");
        }

        Span<byte> signature = stackalloc byte[SignatureBytes];
        if (document.SignatureBase64 is not { Length: SignatureBytes / 3 * 4 } ||
            !Convert.TryFromBase64String(document.SignatureBase64, signature, out var written) || written != SignatureBytes)
        {
            return new SecurityViolationError("The release signature must encode exactly 96 bytes in Base64.");
        }

        // A read-only span can still have a mutable owner. Authenticate and parse a single bounded snapshot.
        var manifest = manifestUtf8Bytes.ToArray();
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(pinned.SubjectPublicKeyInfoDer, out _);
            if (!key.VerifyData(manifest, signature, HashAlgorithmName.SHA384, SignatureFormat))
            {
                return new SecurityViolationError("The release signature does not match the manifest.");
            }
        }
        catch (CryptographicException)
        {
            return new SecurityViolationError("The release signature could not be verified.");
        }

        return manifest;
    }

    public static Result<byte[]> SignManifestForTooling(ReadOnlySpan<byte> manifestUtf8Bytes, string keyId, ECDsa privateKey)
    {
        if (manifestUtf8Bytes.Length is 0 or > BundleManifest.MaxBytes || !ReleaseSigningPublicKey.IsValidKeyId(keyId))
        {
            return new InvalidValueError("The release manifest size or signing key identifier is invalid.");
        }

        try
        {
            if (privateKey is null || !ReleaseSigningPublicKey.IsP384(privateKey))
            {
                return new InvalidValueError("Release signing requires a NIST P-384 private key.");
            }

            var signature = privateKey.SignData(manifestUtf8Bytes, HashAlgorithmName.SHA384, SignatureFormat);
            if (signature.Length != SignatureBytes)
            {
                return new SecurityViolationError("The signing key produced an unexpected signature length.");
            }

            var document = new ReleaseSignatureDocument(1, ExpectedAlgorithm, keyId, Convert.ToBase64String(signature));
            return JsonSerializer.SerializeToUtf8Bytes(document, ReleaseJsonContext.Default.ReleaseSignatureDocument);
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException or ObjectDisposedException)
        {
            return new SecurityViolationError("The release manifest could not be signed.");
        }
    }
}
