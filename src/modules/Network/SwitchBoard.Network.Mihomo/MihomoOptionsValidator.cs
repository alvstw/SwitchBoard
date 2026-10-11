using Microsoft.Extensions.Options;

namespace SwitchBoard.Network.Mihomo;

internal sealed class MihomoOptionsValidator : IValidateOptions<MihomoOptions>
{
    public ValidateOptionsResult Validate(string? name, MihomoOptions options)
    {
        if (!MihomoControllerAddress.TryParse(options.Controller, out _, out var error))
        {
            return ValidateOptionsResult.Fail($"{MihomoOptions.SectionName}:{nameof(MihomoOptions.Controller)}: {error}");
        }

        if (options.TimeoutSeconds is < 1 or > 60)
        {
            return ValidateOptionsResult.Fail(
                $"{MihomoOptions.SectionName}:{nameof(MihomoOptions.TimeoutSeconds)} must be between 1 and 60.");
        }

        foreach (var watched in options.WatchedTcpControllers)
        {
            if (!MihomoControllerAddress.TryParse(watched, out var address, out var watchedError) || address.UnixSocketPath is not null)
            {
                return ValidateOptionsResult.Fail(
                    $"{MihomoOptions.SectionName}:{nameof(MihomoOptions.WatchedTcpControllers)}: '{watched}' is not a loopback HTTP address. {watchedError}");
            }
        }

        if (options.Secret is { } secret && secret.Any(char.IsControl))
        {
            return ValidateOptionsResult.Fail(
                $"{MihomoOptions.SectionName}:{nameof(MihomoOptions.Secret)} must not contain control characters.");
        }

        return ValidateOptionsResult.Success;
    }
}
