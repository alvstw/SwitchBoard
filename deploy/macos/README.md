# macOS deployment templates

These files describe how an installed SwitchBoard runs. They are templates for the installer, which embeds them
and fills in the words between `@` signs from its settings. Nothing here is applied by building or testing the
repository.

| File | Installed as | Purpose |
| --- | --- | --- |
| `local.switchboard.engine.plist` | `/Library/LaunchDaemons/<label prefix>.engine.plist` | Starts the proxy engine at boot, as root, with a fixed command line |
| `local.switchboard.daemon.plist` | `/Library/LaunchDaemons/<label prefix>.daemon.plist` | Starts the SwitchBoard daemon at boot, as the service account |
| `local.switchboard.web.plist` | `/Library/LaunchDaemons/<label prefix>.web.plist` | Starts the web gateway at boot, as an account of its own: it serves the dashboard and passes API calls to the daemon |
| `switchboard` | `/usr/local/bin/switchboard` | Runs the operator CLI as the service account, through `sudo` |

| Word | Filled with | Default |
| --- | --- | --- |
| `@PREFIX@` | where SwitchBoard is installed | `/Library/Application Support/SwitchBoard` |
| `@LOG_DIRECTORY@` | where both jobs log | `/Library/Logs/SwitchBoard` |
| `@LABEL_PREFIX@` | prefix of the launchd labels | `local.switchboard` |
| `@SERVICE_ACCOUNT@` | the role account the daemon runs as | `_switchboard` |
| `@WEB_ACCOUNT@` | the role account the web gateway runs as | `_switchboard_web` |
| `@WEB_PORT@` | loopback port the dashboard is served on | 7781 |
| `@DOTNET_ROOT@` | the root-owned .NET installation | `/usr/local/share/dotnet` |
| `@API_PORT@` | loopback port of the API | 7780 |
| `@ENGINE_UI_PORT@` | loopback port on which the engine's own web UI can be opened | 9090 |
| `@FORMER_CONTROLLER_PORT@` | the loopback port the engine's controller used to listen on, which the daemon keeps watching | read from the adopted configuration |

The installer refuses a setting that is not plain text and a template that still contains a word it does not
know, so nothing can add a key, a quote, or a command to a root-owned file. Rendered with the defaults, all
three property lists pass `plutil -lint`; a test checks that.

Rules that must survive any change to these files:

- The daemon and the web gateway are each started as one executable. It finds the root-owned .NET runtime
  through `DOTNET_ROOT`, which both job definitions and the wrapper set.
- The engine job has no `EnvironmentVariables` key, and its arguments are exactly the binary, its home, its
  configuration file, and the Unix socket of its controller.
- The daemon job names a `UserName` that is neither root nor a person's account.
- The web gateway job names a third account, not the daemon's, and is told nothing about the engine, its socket,
  or the database: only where the dashboard's files are and which loopback port the daemon is on.
- Every path they name is owned by root and writable only by root, except the data directory, which belongs to
  the service account.
- The daemon job allows the gateway to the engine's own web UI but never opens it. Opening is a runtime action
  that needs the `Administer` permission.
