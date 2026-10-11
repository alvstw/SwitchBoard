using FastEndpoints;

namespace SwitchBoard.Daemon.Http;

/// <summary>
/// The places a value of a request is not taken from when it belongs in the body.
/// </summary>
// SECURITY INVARIANT: what a request's body says is taken from the body alone. The framework fills a request
// from its body and then, over that, from the address and from form fields: a value in the address would
// replace the one in the body, and a request could say one thing where it is read and logged and do another.
// A value that belongs in the body is marked with this, and is then filled from the body and nothing else.
internal static class BodyOnly
{
    public const Source Not = Source.QueryParam | Source.RouteParam | Source.FormField;
}
