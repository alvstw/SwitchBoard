using Microsoft.Extensions.Options;
using SwitchBoard.WebGateway;

// SECURITY INVARIANT: the gateway is what a browser talks to. It parses whatever a page or a local process sends
// it, so it must never hold root. Started as root, it exits.
if (Environment.IsPrivilegedProcess)
{
    Console.Error.WriteLine("SwitchBoard.WebGateway must not run as root. Start it as an unprivileged account.");
    return 1;
}

try
{
    await WebGatewayHost.Build(args).RunAsync();
    return 0;
}
catch (OptionsValidationException invalid)
{
    // A setting it cannot run with is said plainly, once, instead of as a stack trace.
    Console.Error.WriteLine(string.Join(Environment.NewLine, invalid.Failures));
    return 1;
}
