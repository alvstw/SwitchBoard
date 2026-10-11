using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SwitchBoard.Cli.MacOS;

/// <summary>
/// The account's trust settings, through macOS's own security library. The library is called directly: nothing
/// of SwitchBoard's on the unprivileged side starts a process, and this is no exception.
/// </summary>
// SECURITY INVARIANT: the only trust this ever writes is for the account that runs it (the user's domain, never
// the administrator's or the system's), for TLS, and for one name. The limits are in one place, Settings, and
// nothing else in this class builds a trust setting. A caller cannot widen any of them: it supplies a
// certificate and a name, and the certificate was held to its scope before it got here. What its key may do
// is the certificate's own limit, which the scope holds; said again here it would make macOS pass the whole
// setting over, because the TLS policy asks for no use of a key and the two would not match.
internal sealed partial class MacOSAccountTrust : IAccountTrust
{
    internal const int Done = 0;
    internal const int NotFound = -25300;

    private const string Security = "/System/Library/Frameworks/Security.framework/Security";
    private const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";

    // The account's own trust settings. The administrator's are 1 and the system's 2, and neither is ever used.
    internal const int AccountDomain = 0;

    // What the system calls trusting a certificate that signs for itself. Its other word, for one that
    // something else signed, is refused for a certificate of this kind.
    private const int TrustRoot = 1;
    private const string TlsServerPolicyName = "sslServer";
    private const uint Utf8 = 0x08000100;
    private const nint SignedInteger32 = 3;

    private static readonly Lazy<Names> Known = new(() => new Names());

    public AccountTrustState StateOf(X509Certificate2 certificate, string name)
    {
        var reference = Reference(certificate);
        try
        {
            var status = SecTrustSettingsCopyTrustSettings(reference, AccountDomain, out var settings);
            if (status == NotFound)
            {
                return AccountTrustState.NotTrusted;
            }

            if (status != Done)
            {
                return AccountTrustState.Unreadable;
            }

            try
            {
                // No constraint at all means trusted for everything, which this command never writes.
                if (CFArrayGetCount(settings) != 1)
                {
                    return AccountTrustState.TrustedOtherwise;
                }

                var only = CFArrayGetValueAtIndex(settings, 0);
                var names = Known.Value;
                return SaysNothingMore(only)
                    && TextAt(only, names.PolicyString) == name
                    && NumberAt(only, names.Result) == TrustRoot
                    && IsForTls(CFDictionaryGetValue(only, names.Policy))
                    ? AccountTrustState.Trusted
                    : AccountTrustState.TrustedOtherwise;
            }
            finally
            {
                CFRelease(settings);
            }
        }
        finally
        {
            CFRelease(reference);
        }
    }

    public bool Accepts(X509Certificate2 certificate, string name, out string? why)
    {
        why = null;
        var reference = Reference(certificate);
        var host = CFStringCreateWithCString(0, name, Utf8);
        var policy = SecPolicyCreateSSL(server: true, host);
        nint trust = 0;
        nint error = 0;
        try
        {
            var status = SecTrustCreateWithCertificates(reference, policy, out trust);
            if (status != Done)
            {
                why = Describe(status);
                return false;
            }

            // What is asked is what this Mac holds. Nothing is fetched to answer it.
            _ = SecTrustSetNetworkFetchAllowed(trust, allowed: false);
            if (SecTrustEvaluateWithError(trust, out error))
            {
                return true;
            }

            why = error == 0 ? "macOS gave no reason" : Owned(CFErrorCopyDescription(error));
            return false;
        }
        finally
        {
            Release(error);
            Release(trust);
            CFRelease(policy);
            CFRelease(host);
            CFRelease(reference);
        }
    }

    public int Trust(X509Certificate2 certificate, string name)
    {
        var reference = Reference(certificate);
        var settings = Settings(name);
        try
        {
            return SecTrustSettingsSetTrustSettings(reference, AccountDomain, settings);
        }
        finally
        {
            CFRelease(settings);
            CFRelease(reference);
        }
    }

    public int Remove(X509Certificate2 certificate)
    {
        var reference = Reference(certificate);
        try
        {
            return SecTrustSettingsRemoveTrustSettings(reference, AccountDomain);
        }
        finally
        {
            CFRelease(reference);
        }
    }

    public string Describe(int status)
    {
        var message = SecCopyErrorMessageString(status, 0);
        if (message == 0)
        {
            return $"status {status}";
        }

        try
        {
            return $"{Text(message)} (status {status})";
        }
        finally
        {
            CFRelease(message);
        }
    }

    /// <summary>The one trust setting this class writes, as what it says. For a test to read.</summary>
    internal static (string? Name, int? Result, string? Policy, bool IsForTls, IReadOnlyList<string> Says) Read(string name)
    {
        var settings = Settings(name);
        try
        {
            var names = Known.Value;
            var policy = CFDictionaryGetValue(settings, names.Policy);
            return (TextAt(settings, names.PolicyString), NumberAt(settings, names.Result), PolicyOf(policy), IsForTls(policy), KeysOf(settings));
        }
        finally
        {
            CFRelease(settings);
        }
    }

    // Trusted as a root for itself, for the TLS policy made for this one name, and for that name's string.
    // Each is a limit: without a policy the certificate would be trusted for every purpose, and without the
    // string for every name.
    private static nint Settings(string name)
    {
        var names = Known.Value;
        var host = CFStringCreateWithCString(0, name, Utf8);
        var policy = SecPolicyCreateSSL(server: true, host);
        var result = Number(TrustRoot);
        try
        {
            ReadOnlySpan<nint> keys = [names.Policy, names.PolicyString, names.Result];
            ReadOnlySpan<nint> values = [policy, host, result];
            return CFDictionaryCreate(0, keys, values, keys.Length, names.KeyCallBacks, names.ValueCallBacks);
        }
        finally
        {
            // The dictionary keeps what it holds; these were this method's own references.
            CFRelease(result);
            CFRelease(policy);
            CFRelease(host);
        }
    }

    // A setting may say more than this class writes: an error to overlook, an application, a use of the key.
    // Any of those makes it another setting than ours. The policy's name is what the system adds by itself.
    private static bool SaysNothingMore(nint setting)
    {
        var names = Known.Value;
        return KeysOf(setting).All(key => key is "kSecTrustSettingsPolicy" or "kSecTrustSettingsPolicyString" or "kSecTrustSettingsResult" or "kSecTrustSettingsPolicyName")
            && (CFDictionaryGetValue(setting, names.PolicyName) == 0 || TextAt(setting, names.PolicyName) == TlsServerPolicyName);
    }

    private static List<string> KeysOf(nint dictionary)
    {
        var count = (int)CFDictionaryGetCount(dictionary);
        var keys = new nint[count];
        CFDictionaryGetKeysAndValues(dictionary, keys, 0);
        return [.. keys.Select(key => CFGetTypeID(key) == CFStringGetTypeID() ? Text(key) : "?")];
    }

    private static bool IsForTls(nint policy) => PolicyOf(policy) is { } said && said == Text(Known.Value.Tls);

    /// <summary>The number a policy goes by, whether a setting holds the policy itself or only its number.</summary>
    private static string? PolicyOf(nint policy)
    {
        if (policy == 0)
        {
            return null;
        }

        var kind = CFGetTypeID(policy);
        if (kind == CFStringGetTypeID())
        {
            return Text(policy);
        }

        if (kind != SecPolicyGetTypeID())
        {
            return null;
        }

        var properties = SecPolicyCopyProperties(policy);
        if (properties == 0)
        {
            return null;
        }

        try
        {
            return TextAt(properties, Known.Value.PolicyNumber);
        }
        finally
        {
            CFRelease(properties);
        }
    }

    private static nint Reference(X509Certificate2 certificate)
    {
        var encoded = certificate.RawData;
        var data = CFDataCreate(0, encoded, encoded.Length);
        try
        {
            var reference = SecCertificateCreateWithData(0, data);
            return reference != 0 ? reference : throw new InvalidOperationException("macOS did not take the certificate as one.");
        }
        finally
        {
            CFRelease(data);
        }
    }

    private static nint Number(int value) => CFNumberCreate(0, SignedInteger32, in value);

    private static int? NumberAt(nint dictionary, nint key)
    {
        var number = CFDictionaryGetValue(dictionary, key);
        return number != 0 && CFNumberGetValue(number, SignedInteger32, out var value) ? value : null;
    }

    private static string? TextAt(nint dictionary, nint key)
    {
        var text = CFDictionaryGetValue(dictionary, key);
        return text == 0 ? null : Text(text);
    }

    /// <summary>The text of something this method was given to release, released.</summary>
    private static string Owned(nint text)
    {
        if (text == 0)
        {
            return string.Empty;
        }

        try
        {
            return Text(text);
        }
        finally
        {
            CFRelease(text);
        }
    }

    private static void Release(nint reference)
    {
        if (reference != 0)
        {
            CFRelease(reference);
        }
    }

    private static string Text(nint text)
    {
        Span<byte> buffer = stackalloc byte[1024];
        return CFStringGetCString(text, buffer, buffer.Length, Utf8)
            ? Encoding.UTF8.GetString(buffer[..buffer.IndexOf((byte)0)])
            : string.Empty;
    }

    // The names of a trust setting's parts. The security library's header defines each as a constant string that
    // says its own name, so that is what they are here; they are made once and kept for as long as the program
    // runs. How a dictionary keeps what it is given is a value the foundation library does export, and so are
    // the number the TLS policy goes by and the name a policy's number is kept under.
    private sealed class Names
    {
        public Names()
        {
            var foundation = NativeLibrary.Load(CoreFoundation);
            var security = NativeLibrary.Load(Security);
            Policy = CFStringCreateWithCString(0, "kSecTrustSettingsPolicy", Utf8);
            PolicyName = CFStringCreateWithCString(0, "kSecTrustSettingsPolicyName", Utf8);
            PolicyString = CFStringCreateWithCString(0, "kSecTrustSettingsPolicyString", Utf8);
            Result = CFStringCreateWithCString(0, "kSecTrustSettingsResult", Utf8);
            KeyCallBacks = NativeLibrary.GetExport(foundation, "kCFTypeDictionaryKeyCallBacks");
            ValueCallBacks = NativeLibrary.GetExport(foundation, "kCFTypeDictionaryValueCallBacks");
            Tls = Marshal.ReadIntPtr(NativeLibrary.GetExport(security, "kSecPolicyAppleSSL"));
            PolicyNumber = Marshal.ReadIntPtr(NativeLibrary.GetExport(security, "kSecPolicyOid"));
        }

        public nint Policy { get; }

        public nint PolicyName { get; }

        public nint PolicyString { get; }

        public nint Result { get; }

        public nint Tls { get; }

        public nint PolicyNumber { get; }

        public nint KeyCallBacks { get; }

        public nint ValueCallBacks { get; }
    }

    [LibraryImport(Security)]
    private static partial nint SecCertificateCreateWithData(nint allocator, nint data);

    [LibraryImport(Security)]
    private static partial nint SecPolicyCreateSSL([MarshalAs(UnmanagedType.U1)] bool server, nint hostname);

    [LibraryImport(Security)]
    private static partial int SecTrustSettingsSetTrustSettings(nint certificate, int domain, nint settings);

    [LibraryImport(Security)]
    private static partial int SecTrustSettingsRemoveTrustSettings(nint certificate, int domain);

    [LibraryImport(Security)]
    private static partial int SecTrustSettingsCopyTrustSettings(nint certificate, int domain, out nint settings);

    [LibraryImport(Security)]
    private static partial nint SecCopyErrorMessageString(int status, nint reserved);

    [LibraryImport(Security)]
    private static partial nuint SecPolicyGetTypeID();

    [LibraryImport(Security)]
    private static partial nint SecPolicyCopyProperties(nint policy);

    [LibraryImport(Security)]
    private static partial int SecTrustCreateWithCertificates(nint certificates, nint policies, out nint trust);

    [LibraryImport(Security)]
    private static partial int SecTrustSetNetworkFetchAllowed(nint trust, [MarshalAs(UnmanagedType.U1)] bool allowed);

    [LibraryImport(Security)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool SecTrustEvaluateWithError(nint trust, out nint error);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFErrorCopyDescription(nint error);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFGetTypeID(nint reference);

    [LibraryImport(CoreFoundation)]
    private static partial nuint CFStringGetTypeID();

    [LibraryImport(CoreFoundation)]
    private static partial nint CFDictionaryGetCount(nint dictionary);

    [LibraryImport(CoreFoundation)]
    private static partial void CFDictionaryGetKeysAndValues(nint dictionary, [Out] nint[] keys, nint values);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFDataCreate(nint allocator, ReadOnlySpan<byte> bytes, nint length);

    [LibraryImport(CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint CFStringCreateWithCString(nint allocator, string text, uint encoding);

    [LibraryImport(CoreFoundation)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFStringGetCString(nint text, Span<byte> buffer, nint size, uint encoding);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFNumberCreate(nint allocator, nint type, in int value);

    [LibraryImport(CoreFoundation)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static partial bool CFNumberGetValue(nint number, nint type, out int value);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFDictionaryCreate(nint allocator, ReadOnlySpan<nint> keys, ReadOnlySpan<nint> values, nint count, nint keyCallBacks, nint valueCallBacks);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFDictionaryGetValue(nint dictionary, nint key);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFArrayGetCount(nint array);

    [LibraryImport(CoreFoundation)]
    private static partial nint CFArrayGetValueAtIndex(nint array, nint index);

    [LibraryImport(CoreFoundation)]
    private static partial void CFRelease(nint reference);
}
