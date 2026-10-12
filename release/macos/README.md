# macOS deployment templates

These files describe how an installed SwitchBoard runs. They are templates for the installer, which embeds them
and fills in the words between `@` signs from its settings. Nothing here is applied by building or testing the
repository.

| File | Installed as | Purpose |
| --- | --- | --- |
| `local.switchboard.engine.plist` | `/Library/LaunchDaemons/<label prefix>.engine.plist` | Starts the proxy engine at boot, as root, with a fixed command line |
| `local.switchboard.daemon.plist` | `/Library/LaunchDaemons/<label prefix>.daemon.plist` | Starts the SwitchBoard daemon at boot, as the service account, on sockets launchd holds, with the daemon's own key and certificate |
| `local.switchboard.web.plist` | `/Library/LaunchDaemons/<label prefix>.web.plist` | Starts the web gateway at boot, as an account of its own, on sockets launchd holds, with its own key and certificate: it serves the dashboard and passes API calls to the daemon |
| `switchboard` | `/usr/local/bin/switchboard` | Runs basic words as whoever typed them, without a store, and words that need the installed store as the service account through `sudo -k`, with an explanation before the password is asked |

| Word | Filled with | Default |
| --- | --- | --- |
| `@PREFIX@` | where SwitchBoard is installed | `/Library/Application Support/SwitchBoard` |
| `@LOG_DIRECTORY@` | where launchd writes each job's output, and where the daemon and the web gateway each have a directory for a log of their own | `/Library/Logs/SwitchBoard` |
| `@LABEL_PREFIX@` | prefix of the launchd labels | `local.switchboard` |
| `@SERVICE_ACCOUNT@` | the role account the daemon runs as | `_switchboard` |
| `@WEB_ACCOUNT@` | the role account the web gateway runs as | `_switchboard_web` |
| `@WEB_PORT@` | loopback port the dashboard is served on, and of the two sockets the web gateway's job declares | 7781 |
| `@API_PORT@` | loopback port of the API, and of the two sockets the daemon's job declares | 7780 |
| `@ENGINE_UI_PORT@` | loopback port on which the engine's own web UI can be opened | 9090 |
| `@FORMER_CONTROLLER_PORT@` | the loopback port the engine's controller used to listen on, which the daemon keeps watching | read from the adopted configuration |

The installer refuses a setting that is not plain text and a template that still contains a word it does not
know, so nothing can add a key, a quote, or a command to a root-owned file. Rendered with the defaults, all
three property lists pass `plutil -lint`; a test checks that. Another runs the rendered wrapper with stand-ins
for `sudo` and for the command, and sees which words go which way.

Rules that must survive any change to these files:

- A word that needs the installed store calls `sudo` once, with `-k`: it neither uses nor renews the ticket sudo keeps after a password.
- The wrapper starts the command in two ways and no third. Bare invocation, the sole `--version`, any exact
  `--help`, `-h`, or `-?` before the first `--` (or with no `--`), the three `platform dashboard show`,
  `trust`, and `untrust` words,
  and the exact `machine posture show` run as whoever typed them, without a store. They are told where the
  dashboard's certificate is and its port, and nothing of the store or engine. The script names `/bin/dash`
  without options and starts the caller through `/usr/bin/env -i`, carrying only set `HOME`, `USER`, `LOGNAME`,
  `TERM`, `LANG`, `LC_ALL`, `LC_CTYPE`, `NO_COLOR`, `COLUMNS`, `LINES`, `TMPDIR`, and `__CF_USER_TEXT_ENCODING`,
  plus its fixed startup, certificate, port, and diagnostics settings. No inherited runtime setting reaches
  that program. Both `env` and `sudo` are called by full path; all other script commands are Dash built-ins.
  Every other word goes through `sudo` after one line says why. Both ways come after `cd /` and
  set `SWITCHBOARD_CLI_STARTUP` themselves, to `NoStore` or `InstalledStore`. The CLI checks again: caller
  startup refuses store words. Both installed modes hide `--data-dir` and refuse it for actions; caller
  help before that terminator acts on no supplied path, and installed-store startup refuses the option
  even with help. A help word after the terminator is an argument. The command expands no `@` response file,
  in any startup state, and disables runtime startup hooks even when started directly.
- The daemon's and the web gateway's jobs each declare two stream sockets under `Sockets`, one on `127.0.0.1`
  and one on `::1`, at that program's port, and no other socket. The addresses are written in the template and
  no word fills them in. The key they are declared under, `Api` and `Dashboard`, is the name the program asks
  launchd by: `SocketNames` in `SwitchBoard.Transport`.
- Each of the two jobs names its certificate, its key, the directory named `scratch` for the key it serves
  with, and its own log directory, as paths the installer's `Layout` has under the same names. The web
  gateway's job names the daemon's certificate and never the daemon's key.
- The daemon and the web gateway are each started as one executable that has the .NET runtime inside its own
  file. Neither job definition, nor the wrapper, names a .NET runtime on the Mac: no `DOTNET_ROOT`. Both
  job definitions and the wrapper set `DOTNET_EnableDiagnostics` to `0`, which the runtime inside a program
  reads: no debugger, no profiler, and no diagnostic channel is opened to a program that holds the store.
- The engine job has no `EnvironmentVariables` key, and its arguments are exactly the binary, its home, its
  configuration file, and the Unix socket of its controller.
- The daemon job names a `UserName` that is neither root nor a person's account.
- The web gateway job names a third account, not the daemon's, and is told nothing about the engine, its socket,
  or the database: only where the dashboard's files are, which loopback port the daemon is on, and where the
  daemon's certificate is.
- Every path they name is owned by root and writable only by root, except the data directory and the daemon's
  `scratch` and log directories, which belong to the service account, and the web gateway's `scratch` and log
  directories, which belong to its own.
- The daemon job allows the gateway to the engine's own web UI but never opens it. Opening is a runtime action
  that needs the `Administer` permission.
