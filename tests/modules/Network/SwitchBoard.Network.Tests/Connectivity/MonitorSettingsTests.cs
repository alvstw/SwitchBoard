using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Network.Abstractions.Connectivity;
using SwitchBoard.Network.Application;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Tests.Fakes;

namespace SwitchBoard.Network.Tests.Connectivity;

public sealed class MonitorSettingsTests
{
    private static ValidateOptionsResult Validate(Action<MonitorOptions> change)
    {
        var options = new MonitorOptions();
        change(options);
        return new MonitorOptionsValidator().Validate(name: null, options);
    }

    private static IEnumerable<string> Failures(ValidateOptionsResult result) => result.Failures ?? [];

    private static ServiceProvider Module(params (string Key, string Value)[] settings) => Module(_ => { }, settings);

    private static ServiceProvider Module(Action<IServiceCollection> more, params (string Key, string Value)[] settings)
    {
        var services = new ServiceCollection()
            .AddSingleton<IConfiguration>(new ConfigurationBuilder().AddInMemoryCollection(settings.Select(setting => KeyValuePair.Create(setting.Key, (string?)setting.Value))).Build())
            .AddLogging()
            .AddNetworkModule();
        more(services);
        return services.BuildServiceProvider(validateScopes: true);
    }

    [Fact]
    public void As_they_come_the_settings_are_valid()
    {
        var options = new MonitorOptions();

        Assert.True(new MonitorOptionsValidator().Validate(name: null, options).Succeeded);
        Assert.Empty(options.Pages);
        Assert.Same(MonitorOptions.AgreedPages, options.PagesInUse);
        Assert.Equal(TimeSpan.FromSeconds(5), options.PageDeadline);
    }

    // SECURITY INVARIANT: a probe never sends a request in the clear to another machine. The agreed pages are
    // held to the same rule as the ones a person names.
    [Fact]
    public void The_agreed_pages_are_all_asked_for_over_tls_from_three_different_operators()
    {
        Assert.All(MonitorOptions.AgreedPages, page => Assert.True(MonitorOptionsValidator.IsAnAcceptablePage(page), page));
        Assert.All(MonitorOptions.AgreedPages, page => Assert.Equal(Uri.UriSchemeHttps, new Uri(page).Scheme));
        Assert.Equal(["apple.com", "cloudflare.com", "gstatic.com"], MonitorOptions.AgreedPages.Select(page => string.Join('.', new Uri(page).Host.Split('.')[^2..])).Order());
        Assert.True(MonitorOptions.AgreedPages.Count <= MonitorOptions.MostPages);
    }

    [Theory]
    [InlineData("https://www.gstatic.com/generate_204")]
    [InlineData("https://example.test:8443/a?b=c")]
    [InlineData("HTTPS://EXAMPLE.TEST/")]
    [InlineData("https://127.0.0.1:8443/")]
    [InlineData("http://127.0.0.1:8080/204")]
    [InlineData("http://127.8.9.10/204")]
    [InlineData("http://localhost:8080/204")]
    [InlineData("http://LOCALHOST:8080/204")]
    [InlineData("http://[::1]:8080/204")]
    public void A_page_is_asked_for_over_tls_or_from_this_machine(string page)
    {
        Assert.True(Validate(options => options.Pages.Add(page)).Succeeded);

        // What is sent is the address as it is read here, and that is held to the same rule.
        Assert.True(MonitorOptionsValidator.IsAnAcceptablePage(new Uri(page).AbsoluteUri));
    }

    [Theory]
    [InlineData("http://example.test/204")]
    [InlineData("http://192.168.1.1/204")]
    [InlineData("http://10.0.0.1/")]
    [InlineData("http://0.0.0.0/")]
    [InlineData("http://[::]/")]
    [InlineData("http://[fe80::1]/")]
    [InlineData("http://127.0.0.1.example.test/204")]
    [InlineData("http://localhost.example.test/")]
    [InlineData("http://user@127.0.0.1/")]
    [InlineData("https://user:secret@example.test/")]
    [InlineData("ftp://example.test/204")]
    [InlineData("file:///etc/hosts")]
    [InlineData("unix:///var/run/a.sock")]
    [InlineData("//example.test/204")]
    [InlineData("/generate_204")]
    [InlineData("example.test/204")]
    [InlineData("not an address")]
    [InlineData("")]
    public void A_page_that_would_be_asked_for_in_the_clear_or_is_no_address_is_refused(string page)
    {
        var result = Validate(options => options.Pages.Add(page));

        Assert.True(result.Failed);
        Assert.Contains("Network:Monitor:Pages", Assert.Single(Failures(result)), StringComparison.Ordinal);
    }

    [Fact]
    public void Every_page_that_is_refused_is_named()
    {
        var result = Validate(options =>
        {
            options.Pages.Add("https://fine.example.test/");
            options.Pages.Add("http://one.example.test/");
            options.Pages.Add("http://two.example.test/");
        });

        Assert.Equal(2, Failures(result).Count());
        Assert.Contains(Failures(result), failure => failure.Contains("'http://one.example.test/'", StringComparison.Ordinal));
        Assert.Contains(Failures(result), failure => failure.Contains("'http://two.example.test/'", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(MonitorOptions.MostPages, true)]
    [InlineData(MonitorOptions.MostPages + 1, false)]
    public void No_more_pages_are_named_than_are_asked(int count, bool valid)
    {
        var result = Validate(options =>
        {
            for (var index = 0; index < count; index++)
            {
                options.Pages.Add($"https://page-{index}.example.test/");
            }
        });

        Assert.Equal(valid, result.Succeeded);
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(-5, false)]
    [InlineData(MonitorOptions.LowestDeadlineSeconds, true)]
    [InlineData(MonitorOptions.HighestDeadlineSeconds, true)]
    [InlineData(MonitorOptions.HighestDeadlineSeconds + 1, false)]
    [InlineData(30, false)]
    public void A_page_is_given_no_less_than_the_lowest_deadline_and_no_more_than_the_highest(int seconds, bool valid)
    {
        Assert.Equal(valid, Validate(options => options.PageDeadlineSeconds = seconds).Succeeded);
    }

    // A probe waits for two deadlines at most: the first page, and then the others together. The monitor gives
    // up on a probe that has not come back, and that must never be one that is still asking in good order: a
    // probe given up on has said nothing, and a dead path would never be seen to be down.
    [Fact]
    public void The_longest_a_probe_can_take_is_shorter_than_the_monitor_waits_for_one()
    {
        Assert.Equal((1, 10), (MonitorOptions.LowestDeadlineSeconds, MonitorOptions.HighestDeadlineSeconds));
        Assert.True(TimeSpan.FromSeconds(2 * MonitorOptions.HighestDeadlineSeconds) < NetworkMonitor.GivenUpAfter - TimeSpan.FromSeconds(5));
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("", true)]
    [InlineData("example.test", true)]
    [InlineData("www.gstatic.com", true)]
    [InlineData("https://example.test", false)]
    [InlineData("example.test/path", false)]
    [InlineData("exa mple.test", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("::1", false)]
    public void The_name_that_is_looked_up_is_a_host_name(string? name, bool valid)
    {
        Assert.Equal(valid, Validate(options => options.ResolvedName = name).Succeeded);
    }

    // ---- as the module sets it up --------------------------------------------------------------------------------

    [Fact]
    public void The_settings_are_read_from_the_network_watch_section()
    {
        using var provider = Module(
            ("Network:Monitor:Pages:0", "https://one.example.test/204"),
            ("Network:Monitor:Pages:1", "http://127.0.0.1:8080/204"),
            ("Network:Monitor:PageDeadlineSeconds", "7"),
            ("Network:Monitor:ResolvedName", "example.test"));

        var options = provider.GetRequiredService<IOptions<MonitorOptions>>().Value;

        Assert.Equal(["https://one.example.test/204", "http://127.0.0.1:8080/204"], options.PagesInUse);
        Assert.Equal(TimeSpan.FromSeconds(7), options.PageDeadline);
        Assert.Equal("example.test", options.ResolvedName);
    }

    // SECURITY INVARIANT: whether the monitor asks anything is not a setting. The recovery mode is stored, and
    // set by an administrator; a value left in the environment from when it was a setting switches nothing on,
    // whatever it says.
    [Theory]
    [InlineData("Watch")]
    [InlineData("7")]
    public async Task The_recovery_mode_is_not_a_setting(string left)
    {
        // The store says off, the setting says otherwise, and the monitor the module brings is run.
        var store = new FakeRecoveryPolicyRepository();
        var probe = new Asked();
        await using var provider = Module(
            services => services.AddScoped<IRecoveryPolicyRepository>(_ => store).AddSingleton<INetworkProbe>(probe),
            ("Network:Monitor:RecoveryMode", left));
        using var stopping = new CancellationTokenSource();

        Assert.NotNull(provider.GetRequiredService<IOptions<MonitorOptions>>().Value);
        Assert.DoesNotContain(typeof(MonitorOptions).GetProperties(), property => property.PropertyType == typeof(RecoveryMode) || property.Name.Contains("Mode", StringComparison.OrdinalIgnoreCase));

        var running = provider.GetRequiredService<INetworkMonitor>().RunAsync(stopping.Token);
        for (var waited = 0; store.Reads == 0 && waited < 3000; waited += 10)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(10));
        }

        await Task.Delay(TimeSpan.FromMilliseconds(200));

        Assert.True(store.Reads >= 1, "The monitor never read the stored mode.");
        Assert.False(running.IsCompleted);
        Assert.Equal(0, probe.Times);
        Assert.Equal(RecoveryMode.Off, provider.GetRequiredService<INetworkWatchRecord>().Read().RecoveryMode);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
    }

    [Theory]
    [InlineData("Network:Monitor:Pages:0", "http://example.test/204")]
    [InlineData("Network:Monitor:PageDeadlineSeconds", "0")]
    public void Settings_that_are_refused_are_refused_when_they_are_read(string key, string value)
    {
        using var provider = Module((key, value));

        var refused = Assert.Throws<OptionsValidationException>(() => provider.GetRequiredService<IOptions<MonitorOptions>>().Value);

        Assert.Contains("Network:Monitor:", Assert.Single(refused.Failures), StringComparison.Ordinal);
    }

    [Fact]
    public void The_module_brings_one_monitor_and_one_place_to_read_what_it_knows()
    {
        using var provider = Module();

        Assert.Same(provider.GetRequiredService<INetworkMonitor>(), provider.GetRequiredService<INetworkMonitor>());
        Assert.Same(provider.GetRequiredService<NetworkWatchRecord>(), provider.GetRequiredService<INetworkWatchRecord>());
        Assert.Empty(provider.GetServices<INetworkProbe>());
    }

    // The module names what it stores through a port and brings no store of its own: that is another project's.
    [Fact]
    public void The_module_brings_no_store_of_its_own()
    {
        using var provider = Module();

        Assert.Null(provider.CreateScope().ServiceProvider.GetService<IRecoveryPolicyRepository>());
    }

    // The monitor lives as long as the program, and what reads the store lives for one piece of work. The way
    // the module hands the monitor the mode reads the store each time, and hands on the mode that is acted on.
    [Fact]
    public async Task The_mode_the_monitor_is_handed_is_read_from_the_store_each_time()
    {
        var store = new FakeRecoveryPolicyRepository();
        await using var provider = Module(services => services.AddScoped<IRecoveryPolicyRepository>(_ => store));
        var read = provider.GetRequiredService<RecoveryModeReader>();

        Assert.Equal(RecoveryMode.Off, await read(CancellationToken.None));

        store.Holding((int)RecoveryMode.Watch);
        Assert.Equal(RecoveryMode.Watch, await read(CancellationToken.None));

        store.Holding(7);
        Assert.Equal(RecoveryMode.Off, await read(CancellationToken.None));

        store.Holding(mode: null);
        Assert.Equal(RecoveryMode.Off, await read(CancellationToken.None));
        Assert.Equal(0, store.Writes);
        Assert.Equal(4, store.Reads);
    }

    [Fact]
    public void The_signal_a_change_raises_is_the_one_the_monitor_sleeps_on()
    {
        using var provider = Module();

        Assert.Same(provider.GetRequiredService<RecoveryModeSignal>(), provider.GetRequiredService<IRecoveryModeSignal>());
    }

    // SECURITY INVARIANT: a mode that cannot be read is off. With no store to read at all, the monitor the
    // module brings asks nothing, and goes on waiting for a mode it can read.
    [Fact]
    public async Task With_no_store_to_read_the_monitor_the_module_brings_is_off_and_goes_on_waiting()
    {
        var probe = new Asked();
        await using var provider = Module(services => services.AddSingleton<INetworkProbe>(probe));
        using var stopping = new CancellationTokenSource();

        var running = provider.GetRequiredService<INetworkMonitor>().RunAsync(stopping.Token);
        await Task.Delay(TimeSpan.FromMilliseconds(300));

        Assert.False(running.IsCompleted);
        Assert.Equal(0, probe.Times);
        Assert.Equal(RecoveryMode.Off, provider.GetRequiredService<INetworkWatchRecord>().Read().RecoveryMode);

        await stopping.CancelAsync();
        await running.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(running.IsCompletedSuccessfully);
    }

    private sealed class Asked : INetworkProbe
    {
        private int _times;

        public int Times => Volatile.Read(ref _times);

        public ProbeKind Kind => ProbeKind.EngineController;

        public Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _times);
            return Task.FromResult(ProbeReply.Yes);
        }
    }
}
