using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Application;
using SwitchBoard.Platform.Application.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Domain.Access;
using SwitchBoard.Platform.Domain.Audit;

namespace SwitchBoard.Platform.Tests.Storage;

public sealed class RetentionSettingsTests
{
    private static ValidateOptionsResult Validate(Action<RetentionOptions> change)
    {
        var options = new RetentionOptions();
        change(options);
        return new RetentionOptionsValidator().Validate(name: null, options);
    }

    private static ServiceProvider Module(Action<RetentionOptions>? settings = null)
    {
        var services = new ServiceCollection().AddLogging().AddPlatformModule();
        if (settings is not null)
        {
            services.Configure(settings);
        }

        return services.BuildServiceProvider(validateScopes: true);
    }

    [Fact]
    public void As_they_come_the_settings_are_the_agreed_defaults_and_are_valid()
    {
        var options = new RetentionOptions();

        Assert.Equal("Platform:Retention", RetentionOptions.SectionName);
        Assert.Equal((365, 100_000, 90), (options.AuditDays, options.AuditEntries, options.DeadTokenDays));
        Assert.True(new RetentionOptionsValidator().Validate(name: null, options).Succeeded);
    }

    [Theory]
    [InlineData(ControlAuditConsts.LowestRetentionDays, true)]
    [InlineData(ControlAuditConsts.HighestRetentionDays, true)]
    [InlineData(ControlAuditConsts.LowestRetentionDays - 1, false)]
    [InlineData(ControlAuditConsts.HighestRetentionDays + 1, false)]
    [InlineData(0, false)]
    [InlineData(-1, false)]
    public void The_audit_trail_keeps_an_entry_for_thirty_days_to_ten_years(int days, bool valid)
    {
        var result = Validate(options => options.AuditDays = days);

        Assert.Equal(valid, result.Succeeded);
        if (!valid)
        {
            Assert.StartsWith("Platform:Retention:AuditDays, Platform:Retention:AuditEntries: ", Assert.Single(result.Failures!), StringComparison.Ordinal);
            Assert.Contains($"{days} was given", Assert.Single(result.Failures!), StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(ControlAuditConsts.LowestCap, true)]
    [InlineData(ControlAuditConsts.HighestCap, true)]
    [InlineData(ControlAuditConsts.LowestCap - 1, false)]
    [InlineData(ControlAuditConsts.HighestCap + 1, false)]
    [InlineData(0, false)]
    public void The_audit_trail_holds_a_thousand_to_a_million_entries(int entries, bool valid)
    {
        var result = Validate(options => options.AuditEntries = entries);

        Assert.Equal(valid, result.Succeeded);
        if (!valid)
        {
            Assert.Contains($"{entries} was given", Assert.Single(result.Failures!), StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(AccessTokenConsts.LowestDeadRetentionDays, true)]
    [InlineData(AccessTokenConsts.HighestDeadRetentionDays, true)]
    [InlineData(AccessTokenConsts.LowestDeadRetentionDays - 1, false)]
    [InlineData(AccessTokenConsts.HighestDeadRetentionDays + 1, false)]
    [InlineData(-90, false)]
    public void A_dead_token_is_kept_for_a_day_to_a_year(int days, bool valid)
    {
        var result = Validate(options => options.DeadTokenDays = days);

        Assert.Equal(valid, result.Succeeded);
        if (!valid)
        {
            Assert.StartsWith("Platform:Retention:DeadTokenDays: ", Assert.Single(result.Failures!), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Every_setting_that_is_out_of_range_is_named()
    {
        var result = Validate(options =>
        {
            options.AuditDays = 1;
            options.AuditEntries = 1;
            options.DeadTokenDays = 0;
        });

        Assert.Equal(2, result.Failures!.Count());
        Assert.Contains(result.Failures!, failure => failure.Contains("days; 1 was given", StringComparison.Ordinal) && failure.Contains("entries at most; 1 was given", StringComparison.Ordinal));
        Assert.Contains(result.Failures!, failure => failure.StartsWith("Platform:Retention:DeadTokenDays: ", StringComparison.Ordinal));
    }

    // ---- as the module sets it up --------------------------------------------------------------------------------

    [Fact]
    public void The_module_hands_the_handler_the_models_own_values_made_from_the_settings()
    {
        using var defaults = Module();
        using var chosen = Module(options =>
        {
            options.AuditDays = 30;
            options.AuditEntries = 2_000;
            options.DeadTokenDays = 7;
        });

        Assert.Equal(AuditRetention.Default, defaults.GetRequiredService<AuditRetention>());
        Assert.Equal(DeadTokenRetention.Default, defaults.GetRequiredService<DeadTokenRetention>());
        Assert.Equal(AuditRetention.Create(30, 2_000).Value, chosen.GetRequiredService<AuditRetention>());
        Assert.Equal(DeadTokenRetention.Create(7).Value, chosen.GetRequiredService<DeadTokenRetention>());
    }

    // SECURITY INVARIANT: the audit trail cannot be made to forget by a setting. A value outside its range is
    // refused when the settings are read, which is as the program starts: nothing is trimmed by it first.
    [Theory]
    [InlineData(1, 100_000, 90)]
    [InlineData(365, 10, 90)]
    [InlineData(365, 100_000, 0)]
    public void Settings_that_are_refused_are_refused_when_they_are_read(int auditDays, int auditEntries, int deadTokenDays)
    {
        using var provider = Module(options =>
        {
            options.AuditDays = auditDays;
            options.AuditEntries = auditEntries;
            options.DeadTokenDays = deadTokenDays;
        });

        var refused = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<RetentionOptions>>().Value);

        Assert.StartsWith("Platform:Retention:", Assert.Single(refused.Failures), StringComparison.Ordinal);
        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<AuditRetention>());
        Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<DeadTokenRetention>());
    }

    // It is registered everywhere and runs only where a program hosts it.
    [Fact]
    public void The_module_brings_one_trimmer_and_starts_nothing_by_itself()
    {
        using var provider = Module();

        Assert.Same(provider.GetRequiredService<IStoreTrimmer>(), provider.GetRequiredService<IStoreTrimmer>());
        Assert.IsType<StoreTrimmer>(provider.GetRequiredService<IStoreTrimmer>());
        Assert.Empty(provider.GetServices<Microsoft.Extensions.Hosting.IHostedService>());
    }
}
