namespace SwitchBoard.Transport;

/// <summary>
/// Where a program finds what it serves with. Each program reads these from its own settings; there is none
/// that turns serving over TLS off.
/// </summary>
/// <param name="CertificatePath">The certificate's file. Anyone may read it.</param>
/// <param name="KeyPath">The key's file. Nobody outside the program's own group may.</param>
/// <param name="KeyScratch">
/// The directory of the program's own that the Mac keeps the served key in while it runs:
/// <see cref="ServingKeyScratch"/>. An installed program has one. A program run from source may have none.
/// </param>
public sealed record ServingSettings(string? CertificatePath, string? KeyPath, string? KeyScratch);
