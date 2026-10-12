# How SwitchBoard works

This page explains what each part is for, what talks to what, what is put where, and why it was built this way.
You do not need it to install, but it tells you what you are installing.

## The problem it solves

mihomo, called **the engine** here, has to run as root: only root may create a tunnel device and change the
routing table. The engine also has a control interface, the **controller**, through which it can be told to do
anything: switch proxies, load a new configuration, replace its own binary. In a typical setup that controller
listens on a TCP port, often without a secret. Every program on the machine, in any account, can then drive a
root process.

SwitchBoard changes three things and nothing else:

1. **The controller loses its TCP port.** It is reachable only through a Unix socket in a directory that one
   dedicated account may enter.
2. **Everything that wants to steer the engine goes through SwitchBoard's API**, which asks for an access token,
   allows only a short list of operations, and records each change.
3. **The engine starts at boot**, supervised, instead of from a terminal.

Your proxies, rules, DNS setup, tunnel settings, and proxy port are not touched.

## The parts

```
                 this Mac only (127.0.0.1)                          root
  +---------+      +-------------+      +----------+   socket   +----------+
  | browser | ---> | web gateway | ---> |  daemon  | ---------> |  engine  |
  +---------+      |  port 7781  |      | port 7780|            | (mihomo) |
                   +-------------+      +----------+            +----------+
  +---------+             ^                  ^   |                   ^
  | scripts | ------------+------------------+   v                   |
  +---------+                           +----------+          proxy port, DNS,
                                        | database |          tunnel: unchanged
  +---------------+   sudo              +----------+
  | administrator | -------> switchboard command (issues tokens)
  +---------------+
```

| Part | What it is | Runs as |
| --- | --- | --- |
| **Engine** | mihomo, from a root-owned copy of your binary, with a copy of your configuration | root |
| **Daemon** | The API. The only program that talks to the engine's controller | `_switchboard` |
| **Web gateway** | Serves the dashboard's files and passes the dashboard's requests to the daemon | `_switchboard_web` |
| **Dashboard** | A web page that runs in your browser and calls the API | your browser |
| **`switchboard` command** | Issues, lists, and revokes access tokens | `_switchboard`, through `sudo` |
| **Installer** | Puts all of this in place. It is run from the release folder, and only when you run it | root |

The daemon, the web gateway, the `switchboard` command, and the installer are each one executable file, and
none of them needs a .NET runtime on the Mac. The web gateway and the installer are compiled to native code:
the part of .NET each uses is inside its own file, and it loads nothing else when it starts. So the one
program that runs as root runs exactly the file you checked. The daemon and the `switchboard` command cannot
be compiled that way, so each carries the whole .NET runtime inside its own file: they are the two large
files of a release.

### What happens when you click a proxy in the dashboard

1. Your browser sends `PUT /v1/network/routing/proxy-groups/<group>/selection` to the web gateway, with your access token
   in the `Authorization` header.
2. The web gateway checks that the request is for the API and was not sent by some other web page, and passes
   it on unchanged. It has no token of its own and adds nothing.
3. The daemon looks the token up, checks that it is valid and holds the `Control` permission, and refuses
   otherwise.
4. The daemon asks the engine which groups and members exist, and refuses a group or a member the engine did
   not list.
5. The daemon tells the engine to select that member, through the Unix socket.
6. Once the request becomes a command, the daemon records who asked, what, from which value to which, and
   whether it succeeded, was refused, or failed. A request turned away for no token or too little permission
   is counted in the log of refusals, not in the trail.

## Why three accounts

| Account | Can | Cannot |
| --- | --- | --- |
| root (the engine) | Everything; it has to | |
| `_switchboard` (the daemon) | Enter the socket's directory; read and write its own database | Root's privileges |
| `_switchboard_web` (the web gateway) | Read the dashboard's files; reach the daemon's port, as any program can | Enter the socket's directory; read the database |
| You, and every other program | Reach the API and the dashboard | Reach the engine's controller at all |

The idea is that each step closer to a browser has less to lose. The web gateway is what a browser talks to, so
it holds nothing: no token, no secret, no access to the database or the engine. If it were compromised, the
attacker would have what any local program has, plus what passes through it while they are there.

Neither account can log in, and nobody is added to their groups.

## Ports

| Port | Who listens | Reachable from | After installing |
| --- | --- | --- | --- |
| your proxy port, for example 7890 | engine | as your configuration says | unchanged |
| 53, if your configuration serves DNS | engine | as your configuration says | unchanged |
| your old controller port, for example 9090 | engine | whoever could reach it | **closed** |
| 7780 | daemon | this Mac only | new: the API |
| 7781 | web gateway | this Mac only | new: the dashboard |
| 9090, or what you chose | daemon | this Mac only | new, and only while someone has opened the engine's own web interface; see below |

SwitchBoard's own ports listen on the loopback address only. No setting makes them reachable from another
machine.

## Where things are

```
/Library/Application Support/SwitchBoard/
    current -> releases/@VERSION@     the release in use
    releases/@VERSION@/               daemon, cli, web, dashboard
    engine/current -> versions/...    the engine binary in use
    engine/versions/<hash>/mihomo     a root-owned copy of your engine binary
    config/engine/config.yaml         the copy of your configuration (root only)
    engine-home/                      the engine's own state (root only)
    run/engine/mihomo.sock            the engine's controller
    data/switchboard-2.db             tokens, the audit trail, and the recovery mode (daemon only)
    state/                            what the installer recorded

/Library/LaunchDaemons/local.switchboard.{engine,daemon,web}.plist
/Library/Logs/SwitchBoard/engine.log             engine output
/Library/Logs/SwitchBoard/{daemon,web}.log       startup output
/Library/Logs/SwitchBoard/daemon/daemon.log      daemon log
/Library/Logs/SwitchBoard/web/web.log            web gateway log
/usr/local/bin/switchboard
```

Owners and permissions of each are listed in `WHAT-THE-INSTALLER-DOES.md`.

## What happens to your configuration

The engine runs from a **copy** of your `config.yaml`. Your own file stays where it is, unchanged.

In the copy, these top-level settings are switched off, because each is a way for the file to open a controller
or decide who may use it:

| Setting | What it would do |
| --- | --- |
| `external-controller` | Open the controller on a TCP port |
| `external-controller-tls` | Open it on a TLS port |
| `external-controller-unix` | Open it on another Unix socket |
| `external-controller-pipe` | Open it on a named pipe |
| `external-controller-cors` | Decide which web pages may call it |
| `external-doh-server` | Serve DNS-over-HTTPS from the controller |
| `external-ui-url` | Download a web interface |
| `secret` | Set the controller's secret |

"Switched off" means the line is turned into a comment, like this:

```yaml
# [switchboard: controller closed] external-controller: 127.0.0.1:9090
```

Nothing else in the file is changed: not the order, not the comments, not the spacing. Removing that marker
gives you back your file byte for byte. `external-ui` is kept, but its directory is copied only for a relative
path inside the engine's home, with no empty, `.` or `..` part. A full path or one that leaves that home is not
copied; put the files under the home and give `external-ui` a plain relative path before staging.

The engine is then started with one extra argument that gives it a controller on a Unix socket:

```
mihomo -d <engine-home> -f <the copied config.yaml> -ext-ctl-unix <the socket>
```

Those are its only arguments, and it is given no environment variables.

### When the configuration is refused

The installer edits your configuration as text, line by line, and never by parsing it and writing it out again,
so that it cannot damage a file that works. The price is that it only handles a file in which every top-level
setting starts in the first column of its own line, which is how nearly every mihomo configuration is written.

Lists may be written either way, indented or with their entries in the first column:

```yaml
rules:
- DOMAIN-SUFFIX,example.com,Exit
- MATCH,Exit
```

An entry like that belongs to the setting above it and is left alone. If that setting is one of those switched
off, its entries are switched off with it.

It refuses, rather than guesses, when it meets:

- the whole configuration written as one inline map, `{ ... }`, or as a list;
- a top level that is indented;
- a merge key (`<<:`), a document marker (`---`), or a tag, anchor, or explicit key at the top level;
- any other line in the first column that is not a setting, a list entry, or a comment;
- line breaks other than the usual line feed;
- a controller address or secret written as anything but one plain or quoted value.

The message quotes the line it met. It stops at the first one, so a file with two such lines takes two runs of
`plan` to find both. If yours is refused, rewrite that part plainly in your own file and run `plan` again.

## Access tokens and permissions

Everything except the health check needs an access token. A token looks like `sb_…`, is 256 random bits, and is
shown once when issued. The database holds only a hash of it, so a token cannot be recovered, only replaced.

There are three permissions. They are independent: holding one does not give you another.

| Permission | Allows |
| --- | --- |
| `Observe` | Reading the engine's state, the proxy groups, the leak audit, this Mac's routes, and its posture |
| `Control` | Changing which proxy a group uses |
| `Administer` | Reading the audit trail; opening and closing the engine's own web interface |

Tokens are issued by an administrator with the `switchboard` command, which uses `sudo`. There is no way to
create a token through the API, so nothing that only has network access can give itself one.

## What the daemon may ask the engine

On its own behalf, six things, and no others:

| Request | For |
| --- | --- |
| The version | The status display, and the leak audit |
| The running settings | The status display, the leak audit, and the watch on this Mac's routes, which asks every 30 seconds for the tunnel's device |
| The proxies and groups | The proxy groups display, and the leak audit |
| The rules | The leak audit, and only when someone asks for one |
| Select a member of a group | Changing a selection |
| Test one proxy: ask for one small page through it, and say whether it came back | The network monitor, and only while its recovery mode is `Watch` |

The daemon cannot make the engine load a configuration, upgrade or restart itself, write to its store, or fetch
anything but that one page, because the code to ask for those does not exist in it. The test names one proxy
and one of the monitor's own pages. It never tests a whole group, because on that the engine drops a selection
you made by hand.

The leak audit only reads. It is made from the version, the running settings, the proxies, and the rules, each
asked once, when someone asks for an audit and at no other time. The engine can also be told to switch a rule
off while it runs; the daemon has no code for that either. The running settings can hold the keys of a server
your engine runs: the audit says only that such a setting is set.

The network monitor is installed switched off, and off it asks the engine nothing. `OPERATING.md` says what it
sends when you switch it on, and how.

The watch on this Mac's routes reads the Mac, not the engine, and asks the engine only which device its tunnel
is. Every 30 seconds it reads the kernel's route table with one call, and asks macOS's own configuration for
the lease of the link in use and for the gateway it resolved. It starts no program, sends nothing over the
network, changes nothing, and keeps what it read in memory only.

There is one other path to the engine, described next: while the engine's own web interface is open, the daemon
passes that interface's requests through. Even then it refuses the dangerous ones just named.

## The engine's own web interface

mihomo comes with a web interface of its own, served from the controller. With the controller's TCP port gone,
it would be unreachable. SwitchBoard keeps it available as something you switch on when you want it:

- Someone with the `Administer` permission opens it, from the dashboard or the API, for a number of minutes
  (30 if not said, 8 hours at most).
- Only then does the daemon listen on a port for it (9090 unless you chose another), on this Mac only, and it
  gives you a secret made for that one opening.
- It closes by itself when the time is up, or at once when asked.

Whoever holds that secret while it is open can do part of what that interface offers: look at the engine's
state, switch proxies, test one proxy, close connections, flush the engine's two name caches, and change the
routing mode. That is a list, and what is not on it is refused, whatever the interface shows a button for:

- Of the engine's running settings only the routing mode can be changed. LAN sharing, the listen address, the
  ports, the tunnel, and the log level cannot: the same call would open the engine to the network.
- The test of a whole group and a provider's health check are refused. The first clears a selection you fixed.
- It cannot make the engine upgrade, restart, load another configuration, or update a provider.

Opening and closing are recorded in the audit trail; what is done inside the interface is not. A mode changed
there lasts until the engine restarts. No other page can show the interface inside itself.

## Starting at boot

The engine, the daemon, and the web gateway are system services (`launchd` jobs in `/Library/LaunchDaemons`).
They start when the Mac starts, before anyone logs in, run whichever account is logged in, and are restarted
if they stop. On a Mac with FileVault that means from the moment the disk is unlocked at power-on.

## The audit trail

Every request that becomes a command is recorded, whether it succeeded, was refused, or failed: selecting a
proxy, issuing or revoking a token, opening or closing the engine's web interface. A request turned away for
no token or too little permission is counted in the log of refusals, not in the trail. An entry holds
the time, who asked (which token, or the administrator at the command line), what was asked, the value before
and the value asked for, and the outcome. The dashboard shows it to tokens with `Administer`.

At startup and then once a day, the daemon trims the trail to the newest 100,000 entries within the last
year. Entries can exceed that count between trims; the trail says how many it has dropped and when the
oldest entry it still holds was recorded. An entry names the token that asked by its name and its id, so it
stays whole after the token itself has been removed, which happens 90 days after a token expired or was revoked.

Each entry is chained to the one before it. When an entry is recorded it is given a link: a SHA-256 over the
link of the entry before it and over the entry's own number and everything it says. An entry that is changed
afterwards no longer matches its link, one that is taken out leaves a number missing, and one that is moved
or put in does not follow from the entry before it. The daemon checks the whole chain as it starts and then
once a day, says what it found with the trail, and writes an error to its log when the trail does not verify;
`switchboard platform audit verify` checks it when you ask. When the oldest entries are dropped, the link of
the last one dropped is kept, so what is left can still be checked from its beginning. The trail begins with
a new database only when the upgrade replaces the store of 0.2.1; an upgrade that keeps the same store keeps
the earlier entries too.

That makes tampering evident. It does not prevent it, and it has a limit: whoever can write the database,
which is the daemon's account and root, can also make every link again after the entry they changed, and the
trail then verifies. The chain shows a change made by something that did not do that. A record of the newest
link kept where the daemon cannot write it would close this; it is planned, and this release does not have it.

## What SwitchBoard does not do

- It does not replace mihomo or change how your traffic is routed.
- It does not make anything reachable from another machine that was not before.
- It does not manage your configuration. To change it after installing, you edit the installed copy; see
  `OPERATING.md`.
- It does not start, stop, or upgrade the engine from the dashboard yet.
