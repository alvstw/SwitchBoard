namespace SwitchBoard.Kernel.Results;

/// <summary>
/// The caller did not prove who it is. There is deliberately one undifferentiated form: it never says whether a
/// credential was malformed, unknown, expired, or revoked.
/// </summary>
public sealed record UnauthenticatedError() : Error("The credential is not valid.");
