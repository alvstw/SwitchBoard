namespace SwitchBoard.Transport;

/// <summary>
/// Typed request envelope exchanged across Unix domain sockets.
/// </summary>
public sealed record IpcRequestFrame(
    int ProtocolVersion,
    IpcCommandKind Command,
    string RequestId,
    string? PayloadJson = null);

/// <summary>
/// Typed response envelope returned across Unix domain sockets.
/// </summary>
public sealed record IpcResponseFrame(
    int ProtocolVersion,
    string RequestId,
    bool Ok,
    string? PayloadJson = null,
    IpcErrorDto? Error = null);
