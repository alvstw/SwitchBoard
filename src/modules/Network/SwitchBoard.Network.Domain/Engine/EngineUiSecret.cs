using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// The secret that admits a browser to the engine UI gateway for as long as it is open. A new one is made every
/// time the gateway opens and it is worthless once the gateway closes, which is what makes it acceptable to type
/// into a web page.
/// </summary>
public sealed class EngineUiSecret
{
    private const int Length = 32;

    private readonly byte[] _digest;

    private EngineUiSecret(string value)
    {
        Value = value;
        _digest = SHA256.HashData(Encoding.UTF8.GetBytes(value));
    }

    /// <summary>The secret as the operator types it. Handed out once, when the gateway opens.</summary>
    public string Value { get; }

    public static EngineUiSecret Generate() => new(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(Length)));

    // SECURITY INVARIANT: presented text is hashed first and the digests compared in constant time, so neither
    // its length nor how much of it is right can be learned from how long a refusal takes.
    public bool Matches(string? presented) =>
        presented is not null
        && CryptographicOperations.FixedTimeEquals(_digest, SHA256.HashData(Encoding.UTF8.GetBytes(presented)));

    public override string ToString() => "[redacted]";
}
