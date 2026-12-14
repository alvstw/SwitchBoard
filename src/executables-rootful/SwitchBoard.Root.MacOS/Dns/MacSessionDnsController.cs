using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using SwitchBoard.Root.MacOS.Native;
using static SwitchBoard.Root.MacOS.Native.DarwinNative;

namespace SwitchBoard.Root.MacOS.Dns;

public static class MacSessionDnsController
{
    internal static bool IsValidDnsTarget(string? dnsTargetIpv4) =>
        IPAddress.TryParse(dnsTargetIpv4, out var address)
        && address.AddressFamily == AddressFamily.InterNetwork
        && address.ToString() == dnsTargetIpv4
        && (dnsTargetIpv4 == "127.0.0.1" || address.GetAddressBytes()[0] is not (0 or 127 or >= 224));

    // SECURITY INVARIANT: INV-GUARD-SELFHEAL
    // Only a unique session key is added. No primary service or persistent DNS preference is changed.
    public static ISessionDnsHandle Open(string dnsTargetIpv4)
    {
        if (!IsValidDnsTarget(dnsTargetIpv4))
        {
            throw new ArgumentException("Expected 127.0.0.1 or a unicast IPv4 literal.", nameof(dnsTargetIpv4));
        }

        var scope = new CoreFoundationScope();
        try
        {
            var key = $"State:/Network/Service/com.switchboard.guard.{Guid.NewGuid():D}/DNS";
            var keyRef = scope.Text(key);
            var options = scope.Dictionary();
            CFDictionarySetValue(options, SessionKeys.Value, CoreFoundationScope.True);
            var store = scope.Own(SCDynamicStoreCreateWithOptions(0, scope.Text("com.switchboard.guard"), options, 0, 0));
            var settings = scope.Dictionary();
            scope.Set(settings, "ServerAddresses", scope.Array([scope.Text(dnsTargetIpv4)]));
            scope.Set(settings, "SupplementalMatchDomains", scope.Array([scope.Text("")]));
            scope.Set(settings, "SupplementalMatchOrders", scope.Array([scope.Number(1)]));
            if (SCDynamicStoreAddValue(store, keyRef, settings) == 0 ||
                CFEqual(scope.Own(SCDynamicStoreCopyValue(store, keyRef)), settings) == 0)
            {
                throw new IOException("Could not establish session DNS.");
            }

            return new Session(scope, store, keyRef, key);
        }
        catch
        {
            scope.Dispose();
            throw;
        }
    }

    private static class SessionKeys
    {
        internal static readonly nint Value = Marshal.ReadIntPtr(
            NativeLibrary.GetExport(NativeLibrary.Load(SystemConfiguration), "kSCDynamicStoreUseSessionKeys"));
    }

    private sealed class Session(CoreFoundationScope scope, nint store, nint keyRef, string key) : ISessionDnsHandle
    {
        private readonly Lock _gate = new();
        private bool _closed;
        public string Key => key;

        // SECURITY INVARIANT: INV-GUARD-SELFHEAL
        // Updates the existing session-scoped DNS key atomically in place under _gate so concurrent Dispose
        // cannot release borrowed CoreFoundation handles mid-call.
        public void UpdateTarget(string dnsTargetIpv4)
        {
            if (!IsValidDnsTarget(dnsTargetIpv4))
            {
                throw new ArgumentException("Expected 127.0.0.1 or a unicast IPv4 literal.", nameof(dnsTargetIpv4));
            }

            lock (_gate)
            {
                if (_closed)
                {
                    throw new ObjectDisposedException(nameof(MacSessionDnsController));
                }

                using var updateScope = new CoreFoundationScope();
                var settings = updateScope.Dictionary();
                updateScope.Set(settings, "ServerAddresses", updateScope.Array([updateScope.Text(dnsTargetIpv4)]));
                updateScope.Set(settings, "SupplementalMatchDomains", updateScope.Array([updateScope.Text("")]));
                updateScope.Set(settings, "SupplementalMatchOrders", updateScope.Array([updateScope.Number(1)]));
                if (SCDynamicStoreSetValue(store, keyRef, settings) == 0 ||
                    CFEqual(updateScope.Own(SCDynamicStoreCopyValue(store, keyRef)), settings) == 0)
                {
                    throw new IOException("Could not update session DNS in place.");
                }
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_closed)
                {
                    return;
                }

                _closed = true;
                try
                {
                    if (SCDynamicStoreRemoveValue(store, keyRef) == 0 && SCError() != 1004) // kSCStatusNoKey
                    {
                        throw new IOException("Session DNS removal was not confirmed.");
                    }
                }
                finally
                {
                    scope.Dispose();
                }
            }
        }
    }
}
