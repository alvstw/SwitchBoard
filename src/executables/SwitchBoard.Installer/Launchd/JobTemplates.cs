using System.Globalization;
using System.Reflection;
using System.Security;
using System.Text;

namespace SwitchBoard.Installer.Launchd;

/// <summary>Fills in the launchd job definitions and the CLI wrapper that ship in <c>deploy/macos</c>.</summary>
public static class JobTemplates
{
    public static byte[] EnginePlist(InstallSettings settings) =>
        Render("engine.plist", settings, formerControllerPort: null, SecurityElement.Escape);

    public static byte[] DaemonPlist(InstallSettings settings, int formerControllerPort) =>
        Render("daemon.plist", settings, formerControllerPort, SecurityElement.Escape);

    public static byte[] WebPlist(InstallSettings settings) =>
        Render("web.plist", settings, formerControllerPort: null, SecurityElement.Escape);

    public static byte[] Wrapper(InstallSettings settings) =>
        Render("switchboard", settings, formerControllerPort: null, value => value);

    private static byte[] Render(string name, InstallSettings settings, int? formerControllerPort, Func<string, string?> escape)
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"The template '{name}' is not embedded in the installer.");
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var text = reader.ReadToEnd();

        var values = new Dictionary<string, string>
        {
            ["@PREFIX@"] = settings.Prefix,
            ["@LOG_DIRECTORY@"] = settings.LogDirectory,
            ["@LABEL_PREFIX@"] = settings.LabelPrefix,
            ["@SERVICE_ACCOUNT@"] = settings.ServiceAccount,
            ["@WEB_ACCOUNT@"] = settings.WebAccount,
            ["@WEB_PORT@"] = settings.WebPort.ToString(CultureInfo.InvariantCulture),
            ["@DOTNET_ROOT@"] = settings.DotnetRoot,
            ["@API_PORT@"] = settings.ApiPort.ToString(CultureInfo.InvariantCulture),
            ["@ENGINE_UI_PORT@"] = settings.EngineUiPort.ToString(CultureInfo.InvariantCulture),
            ["@FORMER_CONTROLLER_PORT@"] = (formerControllerPort ?? settings.EngineUiPort).ToString(CultureInfo.InvariantCulture),
        };

        foreach (var (placeholder, value) in values)
        {
            text = text.Replace(placeholder, escape(value), StringComparison.Ordinal);
        }

        // A template word that was not filled in would end up, literally, in a root-owned job definition.
        var leftover = System.Text.RegularExpressions.Regex.Match(text, "@[A-Z_]+@");
        return leftover.Success
            ? throw new InvalidOperationException($"The template '{name}' contains a word the installer does not know: {leftover.Value}.")
            : Encoding.UTF8.GetBytes(text);
    }
}
