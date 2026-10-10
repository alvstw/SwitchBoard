# Operating SwitchBoard

Day-to-day use once it is installed.

Commands that start with `sudo ./installer/switchboard-install` are run inside the release folder,
`@RELEASE@`, which you kept: checking, upgrading, and removing the installation are done from it.

## The three things that are different now

1. **Do not start the engine by hand any more.** It starts at boot. A second copy would fight the first for the
   same ports.
2. **The engine runs from a copy of your configuration.** Editing your original file changes nothing. See
   "Changing the engine's configuration" below.
3. **The engine runs from a copy of its binary.** Updating mihomo through your package manager does not change
   the engine that is running. This release cannot upgrade that copy for you; see "Limits" at the end.

## Access tokens

Tokens are issued from an **administrator account** with the `switchboard` command. It asks for your password.

```sh
# Issue. The token is printed once and cannot be shown again.
switchboard token issue --name my-dashboard --permission Observe --permission Control

# A read-only token that expires in a week.
switchboard token issue --name status-widget --permission Observe --expires-in-days 7

switchboard token list
switchboard token revoke <id>
```

| Permission | Allows |
| --- | --- |
| `Observe` | Seeing the engine's state and the proxy groups |
| `Control` | Changing which proxy a group uses |
| `Administer` | Seeing the audit trail; opening and closing the engine's own web interface |

- Permissions are independent. `Control` without `Observe` can change a selection but cannot list the groups, so
  a dashboard token normally needs both.
- Give each person, browser, or script its own token, with only what it needs. Then you can revoke one without
  disturbing the others, and the audit trail tells them apart by name.
- A token expires after 90 days unless you say otherwise. `--never-expires` exists; prefer not to use it.
- A revoked or expired token stops working on the next request.
- **Another account on this Mac** that is not an administrator cannot issue tokens. Issue one for it and hand it
  over; it then uses the dashboard and the API like anyone else.

## The dashboard

Open `http://127.0.0.1:7781` on this Mac and paste a token. It is remembered for that browser tab only; closing
the tab forgets it.

| Section | Shows | Needs |
| --- | --- | --- |
| Engine | Version, mode, tunnel, proxy port, and whether anything besides SwitchBoard can reach the engine's controller | `Observe` |
| Proxy groups | Each group, its members, and the one in use. Click a member, then confirm, to switch | `Observe`; `Control` to switch |
| Engine's own web UI | Whether mihomo's own web interface is open, and the switch for it | `Observe`; `Administer` to open or close |
| Control audit | Who changed what, newest first | `Administer` |

A section your token may not use says which permission it lacks. Groups in which the engine chooses by itself,
such as fallback and url-test groups, are shown but cannot be switched by hand.

If the Engine section shows a warning that the controller can be reached without SwitchBoard, something has
opened a control port on the engine again. Run `sudo ./installer/switchboard-install verify`.

## The API

For scripts. Send the token in the `Authorization` header.

```sh
TOKEN='sb_...'
curl -s http://127.0.0.1:7780/health
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/engine
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/routing/proxy-groups

# Switch a group to another member. Needs Control.
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"proxy":"<member>"}' 'http://127.0.0.1:7780/v1/routing/proxy-groups/<group>/selection'

curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7780/v1/admin/control-audit?limit=20'
```

| Endpoint | Needs |
| --- | --- |
| `GET /health` | nothing |
| `GET /v1/engine` | `Observe` |
| `GET /v1/routing/proxy-groups` | `Observe` |
| `PUT /v1/routing/proxy-groups/{group}/selection` | `Control` |
| `GET /v1/engine/ui` | `Observe` |
| `POST /v1/engine/ui/open` | `Administer` |
| `POST /v1/engine/ui/close` | `Administer` |
| `GET /v1/admin/control-audit` | `Administer` |

| Answer | Meaning |
| --- | --- |
| 401 | No token, or one that is unknown, expired, or revoked |
| 403 | The token is valid but lacks the permission |
| 404 | No such group |
| 409 | The group does not take a manual selection, or the proxy is not one of its members |
| 503 | The engine did not answer |

URL-encode group names that contain spaces or symbols.

## mihomo's own web interface

It is closed unless you open it. In the dashboard, with an `Administer` token: **Engine's own web UI**, choose
the number of minutes, **Open**. It shows where to open it, the backend address to enter there, and a secret.
**The secret is shown once.** It closes by itself when the time is up, or when you press **Close now**.

From a script:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"lifetimeMinutes":30}' http://127.0.0.1:7780/v1/engine/ui/open
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/engine/ui/close
```

While it is open, whoever has that secret can steer the engine through that interface. Keep it open only as
long as you need it.

## Looking after it

**Is everything all right?**

```sh
sudo ./installer/switchboard-install verify
```

**Logs.** Readable by administrators:

```sh
tail -f /Library/Logs/SwitchBoard/engine.log
tail -f /Library/Logs/SwitchBoard/daemon.log
tail -f /Library/Logs/SwitchBoard/web.log
```

The logs are not rotated in this release. The engine's grows with every connection at its usual log level;
check its size now and then.

**Restart one part.** Restarting the engine interrupts the network for a moment; the other two do not.

```sh
sudo launchctl kickstart -k system/local.switchboard.daemon
sudo launchctl kickstart -k system/local.switchboard.web
sudo launchctl kickstart -k system/local.switchboard.engine
```

**See whether a part is running.**

```sh
sudo launchctl print system/local.switchboard.engine | head -20
```

**Stop a part until the next restart of the Mac, and start it again.**

```sh
sudo launchctl bootout system/local.switchboard.web
sudo launchctl bootstrap system /Library/LaunchDaemons/local.switchboard.web.plist
```

## Changing the engine's configuration

The engine reads `/Library/Application Support/SwitchBoard/config/engine/config.yaml`, which only root can read
or write. To change proxies, rules, or anything else:

```sh
P="/Library/Application Support/SwitchBoard"
sudo cp "$P/config/engine/config.yaml" "$P/config/engine/config.yaml.before"   # a way back
sudo nano "$P/config/engine/config.yaml"
sudo "$P/engine/current/mihomo" -t -d "$P/engine-home" -f "$P/config/engine/config.yaml"   # must say the test is successful
sudo launchctl kickstart -k system/local.switchboard.engine                    # interrupts the network briefly
```

Two rules:

- **Check before you restart.** If the check fails and you restart anyway, the engine will not come up, and it
  will keep being restarted and failing until the file is right. Copy the `.before` file back if in doubt.
- **Do not put the controller settings back**: `external-controller`, `secret`, and the others listed in
  `HOW-IT-WORKS.md`. The engine would open a control port again, the dashboard would warn, and `verify` would
  fail. Leave the lines that begin with `# [switchboard: controller closed]` as they are.

## Upgrading SwitchBoard

Compare the newer zip's SHA-256, unzip it next to this folder as in `INSTALL.md`, go into **the new folder**,
and run its installer with `upgrade`:

```sh
cd /path/to/switchboard-<new version>-<kind of Mac>
sudo ./installer/switchboard-install upgrade
```

It installs the new release beside the current one and restarts the daemon and the web gateway. The engine is
not touched, so the network is not interrupted. If either does not come up on the new release, it goes back by
itself. Tokens and the audit trail are kept.

To go back by hand later: `rollback`, from either folder.

**Coming from release 0.1.0**, whose programs were run through `dotnet` and not directly: it cannot be upgraded
in place, and `upgrade` will say so and change nothing. Remove it with its own installer's `uninstall`, which
keeps your tokens and configuration, start your engine by hand as you used to, and then run `stage` and
`cutover` from this folder.

## Removing it

```sh
sudo ./installer/switchboard-install uninstall            # stops and removes the three jobs and the switchboard command; keeps everything else
sudo ./installer/switchboard-install uninstall --purge    # also removes the copied configuration, the database, the logs, and both accounts
```

Then start your engine the way you did before SwitchBoard. Your original directory and configuration were never
changed.

## When something is wrong

| What you see | Likely cause | What to do |
| --- | --- | --- |
| No network after a restart of the Mac | The engine did not start | `tail /Library/Logs/SwitchBoard/engine.log`; `sudo ./installer/switchboard-install verify`. To get online at once: `sudo ./installer/switchboard-install uninstall`, then start your engine the old way |
| A service does not start, and System Settings, General, Login Items & Extensions shows it switched off under "Allow in the Background" | The background item was switched off | Switch it on, then restart that part as shown above |
| The dashboard does not load | The web gateway is not running | `tail /Library/Logs/SwitchBoard/web.log`; `sudo launchctl kickstart -k system/local.switchboard.web` |
| The dashboard loads but says the daemon did not answer | The daemon is not running | `curl http://127.0.0.1:7780/health`; `tail /Library/Logs/SwitchBoard/daemon.log` |
| "The access token was not accepted" | Expired, revoked, or mistyped | `switchboard token list`; issue a new one |
| "This access token lacks the … permission" | The token was issued without it | Issue a token that has it |
| The Engine section shows nothing and the API answers 503 | The engine is not running, or not answering on its socket | `tail /Library/Logs/SwitchBoard/engine.log` |
| A warning that the controller can be reached without SwitchBoard | A controller setting is back in the configuration | Remove it, check, restart the engine; see above |
| `verify` says a job definition or file is not current | Something edited an installed file | `sudo ./installer/switchboard-install stage` puts it back |
| `switchboard: command not found` | `/usr/local/bin` is not on your `PATH` | Run `/usr/local/bin/switchboard` |

## Limits of this release

- **The engine binary cannot be upgraded through SwitchBoard.** It keeps running the copy made at installation.
  To move to a newer mihomo today: `sudo ./installer/switchboard-install uninstall`, update mihomo, start it by hand as you used to,
  then run `stage` and `cutover` again. Tokens, the audit trail, and the installed configuration are kept.
- The engine cannot be started, stopped, or reconfigured from the dashboard. Use the commands above.
- The dashboard shows state and proxy groups. It does not yet show live traffic, connections, or logs; open
  mihomo's own web interface for those.
- Logs are not rotated.
- A group whose name contains `/` cannot be switched through the API.
- Everything is reachable from this Mac only, by design.
