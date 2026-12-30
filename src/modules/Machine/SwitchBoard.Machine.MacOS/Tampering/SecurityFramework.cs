using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SwitchBoard.Kernel;
using SwitchBoard.Machine.Contracts.Tampering;
using SwitchBoard.Machine.Domain.Tampering;
using SwitchBoard.Machine.MacOS.PropertyLists;

namespace SwitchBoard.Machine.MacOS.Tampering;

/// <summary>Read-only Security.framework calls. Each scope owns its Create, Copy and retained out results.</summary>
internal sealed partial class SecurityFramework : IDisposable
{
    private const string Security = "/System/Library/Frameworks/Security.framework/Security";
    private const uint AdminDomain = 1;
    private const int NoTrustSettings = -25263;
    private const int ItemNotFound = -25300;
    private const uint Utf8 = 0x08000100;
    private static readonly PropertyListReader Reader = new(PropertyListLimits.Default);
    private readonly List<nint> _owned = [];

    internal static Result<PropertyListDictionary> ReadRight(string right)
    {
        using var scope = new SecurityFramework();
        var status = AuthorizationRightGet(right, out var definition);
        scope.Own(definition);
        if (status != 0 || !Is(definition, CFDictionaryGetTypeID()))
        {
            return new SourceReadError(ReadFault.CallFailed, "An authorization right could not be read.");
        }

        return scope.ReadList(definition).Bind(Result<PropertyListDictionary> (list) => list is PropertyListDictionary dictionary
            ? dictionary
            : new SourceReadError(ReadFault.NotAPlainValue, "An authorization right is not a dictionary."));
    }

    internal static UnitResult ReadCertificates(Func<Fingerprint, PropertyListArray, string?, UnitResult> admin,
        Func<Fingerprint, string?, UnitResult> system, CancellationToken cancellationToken)
    {
        using var scope = new SecurityFramework();
        var status = SecTrustSettingsCopyCertificates(AdminDomain, out var trusted);
        scope.Own(trusted);
        if (status != NoTrustSettings)
        {
            if (status != 0)
            {
                return new SourceReadError(ReadFault.CallFailed, "Administrator trust settings could not be read.");
            }

            var read = Visit(trusted, (certificate, digest, detail) =>
            {
                using var entry = new SecurityFramework();
                return entry.TrustSettings(certificate).Bind(settings => admin(digest, settings, detail));
            }, cancellationToken);
            if (read.IsFailure)
            {
                return read;
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        status = SecKeychainOpen("/Library/Keychains/System.keychain", out var keychain);
        scope.Own(keychain);
        if (status != 0 || keychain == 0)
        {
            return new SourceReadError(ReadFault.CallFailed, "The system keychain could not be opened.");
        }

        status = SecItemCopyMatching(scope.CertificateQuery(keychain), out var certificates);
        scope.Own(certificates);
        return status switch
        {
            0 => Visit(certificates, (_, digest, detail) => system(digest, detail), cancellationToken),
            ItemNotFound => UnitResult.Success(),
            _ => new SourceReadError(ReadFault.CallFailed, "The system certificates could not be read."),
        };
    }

    // SECURITY INVARIANT: PRES-MACHINE-READERS
    // Restrict the search to public certificates in this keychain. Never query the default search list,
    // keys, identities or passwords. These are exported constant CFStringRef values, not symbol addresses.
    private nint CertificateQuery(nint keychain)
    {
        var security = NativeLibrary.Load(Security);
        try
        {
            var foundation = NativeLibrary.Load(MacLibraries.CoreFoundation);
            try
            {
                nint Key(string name) => Marshal.ReadIntPtr(NativeLibrary.GetExport(security, name));
                var keys = NativeLibrary.GetExport(foundation, "kCFTypeDictionaryKeyCallBacks");
                var values = NativeLibrary.GetExport(foundation, "kCFTypeDictionaryValueCallBacks");
                var yes = Marshal.ReadIntPtr(NativeLibrary.GetExport(foundation, "kCFBooleanTrue"));
                var query = Created(CFDictionaryCreateMutable(0, 0, keys, values));
                CFDictionarySetValue(query, Key("kSecClass"), Key("kSecClassCertificate"));
                CFDictionarySetValue(query, Key("kSecMatchSearchList"), Created(CFArrayCreate(0, [keychain], 1, 0)));
                CFDictionarySetValue(query, Key("kSecMatchLimit"), Key("kSecMatchLimitAll"));
                CFDictionarySetValue(query, Key("kSecReturnRef"), yes);
                return query;
            }
            finally
            {
                NativeLibrary.Free(foundation);
            }
        }
        finally
        {
            NativeLibrary.Free(security);
        }
    }

    private static UnitResult Visit(nint array, Func<nint, Fingerprint, string?, UnitResult> accept, CancellationToken cancellationToken)
    {
        var elements = Elements(array, SecCertificateGetTypeID());
        if (elements.IsFailure)
        {
            return elements.Error;
        }

        foreach (var certificate in elements.Value)
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var scope = new SecurityFramework();
            var result = scope.Bytes(SecCertificateCopyData(certificate))
                .Bind(bytes => accept(certificate, Fingerprint.Of(bytes), CertificateDetail(bytes)));
            if (result.IsFailure)
            {
                return result;
            }
        }

        return UnitResult.Success();
    }

    internal static string? CertificateDetail(ReadOnlySpan<byte> derBytes)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(derBytes);
            var subject = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            if (string.IsNullOrWhiteSpace(subject))
            {
                subject = certificate.Subject;
            }

            if (string.IsNullOrWhiteSpace(subject))
            {
                return null;
            }

            subject = subject.Trim();
            var issuer = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true)?.Trim();
            return !string.IsNullOrWhiteSpace(issuer) && !string.Equals(issuer, subject, StringComparison.Ordinal)
                ? $"{subject} · issued by {issuer}"
                : subject;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private Result<PropertyListArray> TrustSettings(nint certificate)
    {
        var status = SecTrustSettingsCopyTrustSettings(certificate, AdminDomain, out var settings);
        Own(settings);
        if (status != 0)
        {
            return new SourceReadError(ReadFault.CallFailed, "A certificate's trust settings could not be read.");
        }

        var constraints = Elements(settings, CFDictionaryGetTypeID());
        if (constraints.IsFailure)
        {
            return constraints.Error;
        }

        // SecTrustSettings.h: policy and application constraints are native objects, not plist leaves.
        // Replace them in private copies only, keeping every other field and the order of the constraints.
        var policyKey = Created(CFStringCreateWithCString(0, "kSecTrustSettingsPolicy", Utf8));
        var applicationKey = Created(CFStringCreateWithCString(0, "kSecTrustSettingsApplication", Utf8));
        var copies = new nint[constraints.Value.Length];
        for (var index = 0; index < copies.Length; index++)
        {
            var copy = Created(CFDictionaryCreateMutableCopy(0, 0, constraints.Value[index]));
            var policy = CFDictionaryGetValue(copy, policyKey);
            if (policy != 0 && Is(policy, SecPolicyGetTypeID()))
            {
                CFDictionarySetValue(copy, policyKey, Created(SecPolicyCopyProperties(policy)));
            }

            var application = CFDictionaryGetValue(copy, applicationKey);
            if (application != 0 && Is(application, SecTrustedApplicationGetTypeID()))
            {
                status = SecTrustedApplicationCopyData(application, out var data);
                Own(data);
                if (status != 0 || data == 0)
                {
                    return new SourceReadError(ReadFault.CallFailed, "An application trust constraint could not be read.");
                }

                CFDictionarySetValue(copy, applicationKey, data);
            }

            copies[index] = copy;
        }

        var list = Created(CFArrayCreate(0, copies, copies.Length, 0));
        return ReadList(list).Bind(Result<PropertyListArray> (value) => value is PropertyListArray array
            ? array
            : new SourceReadError(ReadFault.NotAPlainValue, "A certificate's trust settings are not an array."));
    }

    private static Result<nint[]> Elements(nint array, nuint expected)
    {
        if (!Is(array, CFArrayGetTypeID()))
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "A security collection is not an array.");
        }

        var count = CFArrayGetCount(array);
        if (count is < 0 or > TamperingLimits.MostMembers)
        {
            return new SourceReadError(ReadFault.TooManyValues, "A security collection exceeds the member limit.");
        }

        var elements = new nint[count];
        if (count > 0)
        {
            CFArrayGetValues(array, new PropertyListReader.CFRange(0, count), elements);
        }

        return elements.All(item => Is(item, expected))
            ? elements
            : new SourceReadError(ReadFault.NotAPlainValue, "A security collection has an unexpected member.");
    }

    private Result<PropertyListValue> ReadList(nint value)
    {
        if (!CFPropertyListIsValid(value, PropertyListReader.BinaryFormat))
        {
            return new SourceReadError(ReadFault.NotAPlainValue, "A security setting cannot be encoded as a property list.");
        }

        return Bytes(CFPropertyListCreateData(0, value, PropertyListReader.BinaryFormat, 0, 0)).Bind(bytes => Reader.Read(bytes));
    }

    private Result<byte[]> Bytes(nint data)
    {
        Own(data);
        if (!Is(data, CFDataGetTypeID()))
        {
            return new SourceReadError(ReadFault.CallFailed, "The system did not return security data.");
        }

        var count = CFDataGetLength(data);
        if (count <= 0 || count > Reader.Limits.MostBytes)
        {
            return new SourceReadError(ReadFault.TooLarge, "A security value is empty or exceeds the byte limit.");
        }

        var bytes = new byte[count];
        CFDataGetBytes(data, new PropertyListReader.CFRange(0, count), bytes);
        return bytes;
    }

    private static bool Is(nint value, nuint expected) => value != 0 && CFGetTypeID(value) == expected;

    private nint Created(nint value)
    {
        if (value == 0)
        {
            throw new IOException("Core Foundation could not create a security value.");
        }

        Own(value);
        return value;
    }

    private void Own(nint value)
    {
        if (value != 0)
        {
            _owned.Add(value);
        }
    }

    // Borrowed elements remain valid until their arrays are released. Arrays with null callbacks borrow
    // their contents from this same scope, which releases them after the arrays on every return path.
    public void Dispose()
    {
        for (var index = _owned.Count - 1; index >= 0; index--)
        {
            CFRelease(_owned[index]);
        }

        _owned.Clear();
    }

    [LibraryImport(Security, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int AuthorizationRightGet(string right, out nint definition);

    [LibraryImport(Security)]
    private static partial int SecTrustSettingsCopyCertificates(uint domain, out nint certificates);

    [LibraryImport(Security)]
    private static partial int SecTrustSettingsCopyTrustSettings(nint certificate, uint domain, out nint settings);

    [LibraryImport(Security, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int SecKeychainOpen(string path, out nint keychain);

    [LibraryImport(Security)]
    private static partial int SecItemCopyMatching(nint query, out nint result);

    [LibraryImport(Security)]
    private static partial nuint SecCertificateGetTypeID();

    [LibraryImport(Security)]
    private static partial nint SecCertificateCopyData(nint certificate);

    [LibraryImport(Security)]
    private static partial nuint SecPolicyGetTypeID();

    [LibraryImport(Security)]
    private static partial nint SecPolicyCopyProperties(nint policy);

    [LibraryImport(Security)]
    private static partial nuint SecTrustedApplicationGetTypeID();

    [LibraryImport(Security)]
    private static partial int SecTrustedApplicationCopyData(nint application, out nint data);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFRelease(nint value);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFGetTypeID(nint value);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFArrayGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFArrayGetCount(nint array);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFArrayGetValues(nint array, PropertyListReader.CFRange range, Span<nint> values);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFArrayCreate(nint allocator, ReadOnlySpan<nint> values, nint count, nint callbacks);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDictionaryGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDictionaryCreateMutable(nint allocator, nint capacity, nint keys, nint values);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDictionaryCreateMutableCopy(nint allocator, nint capacity, nint source);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDictionaryGetValue(nint dictionary, nint key);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFDictionarySetValue(nint dictionary, nint key, nint value);

    [LibraryImport(MacLibraries.CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint CFStringCreateWithCString(nint allocator, string text, uint encoding);

    [LibraryImport(MacLibraries.CoreFoundation)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFPropertyListIsValid(nint value, nint format);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFPropertyListCreateData(nint allocator, nint value, nint format, nuint options, nint error);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nuint CFDataGetTypeID();

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial nint CFDataGetLength(nint data);

    [LibraryImport(MacLibraries.CoreFoundation)]
    private static partial void CFDataGetBytes(nint data, PropertyListReader.CFRange range, Span<byte> buffer);
}
