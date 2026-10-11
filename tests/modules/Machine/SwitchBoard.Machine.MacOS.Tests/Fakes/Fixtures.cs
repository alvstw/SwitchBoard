namespace SwitchBoard.Machine.MacOS.Tests.Fakes;

/// <summary>
/// Property lists in real shapes with made-up content. None is from anyone's Mac: the text was written by hand
/// in the styles real files are written in, and the two binary ones were made from such text by the system's
/// own converter, so that one fixture at least is laid out the way the system lays a file out.
/// </summary>
internal static class Fixtures
{
    /// <summary>The login window's preferences as the system's own tools write them: tabs, a document type, one key to a line.</summary>
    public const string LoginWindowXml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
        	<key>AccountInfo</key>
        	<dict>
        		<key>FirstLogins</key>
        		<dict>
        			<key>avery</key>
        			<integer>1</integer>
        		</dict>
        		<key>MaximumUsers</key>
        		<integer>2</integer>
        		<key>OnConsole</key>
        		<dict/>
        	</dict>
        	<key>GuestEnabled</key>
        	<false/>
        	<key>OptimizerLastRunForBuild</key>
        	<integer>48700352</integer>
        	<key>RecentUsers</key>
        	<array>
        		<string>avery</string>
        		<string>blake</string>
        	</array>
        	<key>UseVoiceOverLegacyMigrated</key>
        	<true/>
        	<key>lastUser</key>
        	<string>loggedIn</string>
        	<key>lastUserName</key>
        	<string>avery</string>
        </dict>
        </plist>
        """;

    /// <summary>The same list as <see cref="LoginWindowXml"/>, converted to the binary format by <c>plutil -convert binary1</c>.</summary>
    public static byte[] LoginWindowBinary => Convert.FromBase64String(
        "YnBsaXN0MDDXAQIDBAUGBwgPERITFBVbQWNjb3VudEluZm9cbGFzdFVzZXJOYW1lXEd1ZXN0RW5hYmxlZF8QGlVzZVZvaWNlT3Zl"
        + "ckxlZ2FjeU1pZ3JhdGVkXxAYT3B0aW1pemVyTGFzdFJ1bkZvckJ1aWxkWGxhc3RVc2VyW1JlY2VudFVzZXJz0wkKCwwNDlxNYXhp"
        + "bXVtVXNlcnNZT25Db25zb2xlW0ZpcnN0TG9naW5zEALQ0Q8QVWF2ZXJ5EAEICRIC5xvAWGxvZ2dlZEluog8WVWJsYWtlCBcjMD1a"
        + "dX6KkZ6otLa3usDCw8TJ0tUAAAAAAAABAQAAAAAAAAAXAAAAAAAAAAAAAAAAAAAA2w==");

    /// <summary>
    /// Software update's preferences, made up, with every switch stated, a date, numbers, and lists, converted
    /// to the binary format by <c>plutil -convert binary1</c>. The installation of macOS updates is off in it.
    /// </summary>
    public static byte[] SoftwareUpdateBinary => Convert.FromBase64String(
        "YnBsaXN0MDDcAQIDBAUGBwgJCgsMDQ4PDQ0NExQNFg0aXxAVQXV0b21hdGljQ2hlY2tFbmFibGVkXxAgQXV0b21hdGljYWxseUlu"
        + "c3RhbGxNYWNPU1VwZGF0ZXNfEBRMYXN0VXBkYXRlc0F2YWlsYWJsZVxTcGxhdEVuYWJsZWRfEBFBdXRvbWF0aWNEb3dubG9hZF8Q"
        + "FUNyaXRpY2FsVXBkYXRlSW5zdGFsbF8QElJlY29tbWVuZGVkVXBkYXRlc18QFkxhc3RGdWxsU3VjY2Vzc2Z1bERhdGVfEBFDb25m"
        + "aWdEYXRhSW5zdGFsbF8QEFByaW1hcnlMYW5ndWFnZXNfEBVMYXN0U2Vzc2lvblN1Y2Nlc3NmdWxeTGFzdFJlc3VsdENvZGUJCBAA"
        + "CQkJoDNByDZhzIAAAAmiFxhVZW4tR0JSZW4JEAIACAAhADkAXABzAIAAlACsAMEA2gDuAQEBGQEoASkBKgEsAS0BLgEvATABOQE6"
        + "AT0BQwFGAUcAAAAAAAACAQAAAAAAAAAbAAAAAAAAAAAAAAAAAAABSQ==");

    /// <summary>A list written by hand on one line, with no document type, the way a script writes one.</summary>
    public const string EveryKindOnOneLine =
        "<plist version=\"1.0\"><dict><key>text</key><string>café 🔒 &amp; more</string><key>whole</key><integer>-42</integer>"
        + "<key>real</key><real>2.5</real><key>yes</key><true/><key>no</key><false/><key>when</key><date>2026-09-30T04:12:09Z</date>"
        + "<key>bytes</key><data>AAEC\n  /w==</data><key>list</key><array><string>one</string><integer>2</integer><array/></array>"
        + "<key>nothing in it</key><dict/><key>empty text</key><string></string></dict></plist>";

    /// <summary>launchd's record of overrides as launchd writes it, with a made-up job among the system's own.</summary>
    public static string Overrides(params (string Label, bool Disabled)[] entries) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        + "<plist version=\"1.0\">\n<dict>\n"
        + string.Concat(entries.Select(entry => $"\t<key>{entry.Label}</key>\n\t<{(entry.Disabled ? "true" : "false")}/>\n"))
        + "</dict>\n</plist>\n";

    /// <summary>A job file of launchd's, as the system ships one: its label, what it runs, and whether it is disabled as shipped.</summary>
    public static string Job(string label, bool? disabled) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        + "<plist version=\"1.0\">\n<dict>\n"
        + (disabled is { } said ? $"\t<key>Disabled</key>\n\t<{(said ? "true" : "false")}/>\n" : string.Empty)
        + $"\t<key>Label</key>\n\t<string>{label}</string>\n"
        + "\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>/usr/libexec/made-up-server</string>\n\t\t<string>-i</string>\n\t</array>\n"
        + "\t<key>Sockets</key>\n\t<dict>\n\t\t<key>Listener</key>\n\t\t<dict>\n\t\t\t<key>SockServiceName</key>\n\t\t\t<string>made-up</string>\n\t\t</dict>\n\t</dict>\n"
        + "</dict>\n</plist>\n";

    /// <summary>The job file of an agent that launchd keeps running for as long as one file is there.</summary>
    public static string AgentKeptAliveBy(string label, params string[] markers) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        + "<plist version=\"1.0\">\n<dict>\n"
        + "\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>PathState</key>\n\t\t<dict>\n"
        + string.Concat(markers.Select(marker => $"\t\t\t<key>{marker}</key>\n\t\t\t<true/>\n"))
        + "\t\t</dict>\n\t</dict>\n"
        + $"\t<key>Label</key>\n\t<string>{label}</string>\n"
        + "\t<key>Program</key>\n\t<string>/System/Library/CoreServices/made-up-agent</string>\n"
        + "</dict>\n</plist>\n";

    /// <summary>
    /// The flat file of groups in the shape macOS ships it, with made-up members: comments at its head, then one
    /// line for each group, as name, password, number, and members with commas between them.
    /// </summary>
    public static string FlatGroups(string administrators = "root") =>
        "##\n# Group Database\n#\n# A made-up file, written the way the real one is.\n##\n"
        + "nobody:*:-2:\nnogroup:*:-1:\nwheel:*:0:root\ndaemon:*:1:root\nkmem:*:2:root\nsys:*:3:root\ntty:*:4:root\n"
        + "staff:*:20:root\ncertusers:*:29:root,_jabber,_postfix,_cyrus,_calendar,_dovecot\n"
        + "_www:*:70:_devicemgr,_teamsserver\n"
        + $"admin:*:80:{administrators}\n"
        + "_appserveradm:*:81:\n_lpadmin:*:98:\n";

    /// <summary>A bundle's Info.plist as a build writes one.</summary>
    public static string BundleInfo(string identifier, string? version) =>
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
        + "<plist version=\"1.0\">\n<dict>\n"
        + $"\t<key>CFBundleIdentifier</key>\n\t<string>{identifier}</string>\n"
        + "\t<key>CFBundleInfoDictionaryVersion</key>\n\t<string>6.0</string>\n"
        + "\t<key>CFBundleName</key>\n\t<string>XProtect</string>\n"
        + (version is null ? string.Empty : $"\t<key>CFBundleShortVersionString</key>\n\t<string>{version}</string>\n")
        + "\t<key>CFBundleVersion</key>\n\t<string>1</string>\n"
        + "\t<key>LSMinimumSystemVersion</key>\n\t<string>10.15</string>\n"
        + "</dict>\n</plist>\n";
}
