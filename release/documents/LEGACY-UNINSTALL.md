# Remove legacy SwitchBoard 0.3.x

SwitchBoard 1.0 does not upgrade an existing 0.3.x installation in place. The SwitchBoard 1.0 installer refuses to run while any legacy `local.switchboard.*` job plist remains in `/Library/LaunchDaemons`, while the legacy `/usr/local/bin/switchboard` file exists, or while TCP port `7780` is bound.

Run these steps before you install SwitchBoard 1.0 on a Mac that runs 0.3.x.

## Prerequisites

- An administrator account with `sudo` access.
- Access to every desktop macOS account that ran `switchboard platform dashboard trust` under 0.3.x.
- A short maintenance window. Stopping the legacy engine interrupts tunnelled network traffic until you start SwitchBoard 1.0 or another proxy.

## 1. Back up your engine configuration

Your engine configuration holds private keys. Store the backup in a private directory owned only by your account, and never place it inside a Git repository or a shared folder.

If you do not already have a separate copy of your `config.yaml` outside `/Library/Application Support/SwitchBoard`, copy it now before removing SwitchBoard:

```sh
mkdir -m 0700 ~/switchboard-legacy-backup
sudo cp -p "/Library/Application Support/SwitchBoard/engine-home/config.yaml" ~/switchboard-legacy-backup/config.yaml
sudo chown "$(id -un)" ~/switchboard-legacy-backup/config.yaml
chmod 0600 ~/switchboard-legacy-backup/config.yaml
```

If your legacy configuration was stored under `/Library/Application Support/SwitchBoard/config/` instead, copy that file using the same permissions. You will import this file into SwitchBoard 1.0 later with `switchboard network config import`.

## 2. Remove legacy browser certificate trust for each desktop user

Run this step as each macOS desktop user who trusted the legacy 0.3.x certificate, while `/usr/local/bin/switchboard` is still installed. Do not use `sudo`.

1. Remove the legacy dashboard trust entry from the user's login keychain:

```sh
switchboard platform dashboard untrust
```

2. Verify that no legacy SwitchBoard certificate remains in the login keychain:

```sh
security find-certificate -a -c SwitchBoard ~/Library/Keychains/login.keychain-db
```

The command should report that no matching certificate was found. If a legacy SwitchBoard certificate still appears, print its SHA-1 hash with `-Z` and remove it with `security delete-certificate -Z <HASH> ~/Library/Keychains/login.keychain-db`.

## 3. Remove legacy services and files

Choose Option A if you still have the unzipped 0.3.x release folder. Choose Option B if you no longer have the old installer binary.

### Option A: Use the 0.3.x installer

Inside your unzipped 0.3.x release folder, run:

```sh
sudo ./installer/switchboard-install uninstall --purge
```

This stops and removes the three legacy jobs, removes `/usr/local/bin/switchboard`, deletes `/Library/Application Support/SwitchBoard` and `/Library/Logs/SwitchBoard`, and removes `_switchboard` and `_switchboard_web`. Skip ahead to Step 4.

### Option B: Remove legacy 0.3.x manually

Run these commands from an administrator account.

1. Unload all legacy `launchd` jobs. Unloading `local.switchboard.engine` stops the running `mihomo` process and interrupts tunnelled traffic.

```sh
for label in local.switchboard.web local.switchboard.daemon local.switchboard.engine local.switchboard.mihomo local.switchboard.broker; do
	sudo launchctl bootout "system/$label" 2>/dev/null || true
done
```

2. Delete the legacy `launchd` property lists:

```sh
sudo rm -f \
	/Library/LaunchDaemons/local.switchboard.web.plist \
	/Library/LaunchDaemons/local.switchboard.daemon.plist \
	/Library/LaunchDaemons/local.switchboard.engine.plist \
	/Library/LaunchDaemons/local.switchboard.mihomo.plist \
	/Library/LaunchDaemons/local.switchboard.broker.plist
```

3. Confirm that no legacy job, process, or listener on ports `7780` or `7781` remains:

```sh
sudo launchctl list | grep switchboard || true
sudo lsof -nP -iTCP:7780 -iTCP:7781 -sTCP:LISTEN || true
ps -axo pid=,user=,comm= | grep -iE 'switchboard|mihomo' || true
```

Each command should print nothing. If a legacy `mihomo` process is still running, stop it cleanly with `sudo kill -TERM <PID>`.

4. Delete the legacy CLI wrapper, installation directory, and log directory:

```sh
sudo rm -f /usr/local/bin/switchboard
sudo rm -rf "/Library/Application Support/SwitchBoard" /Library/Logs/SwitchBoard
```

5. Delete the obsolete `_switchboard_web` account and group. SwitchBoard 1.0 serves the dashboard from `switchboard-daemon` under `_switchboard` and no longer uses `_switchboard_web`.

```sh
sudo dscl . -delete /Users/_switchboard_web 2>/dev/null || true
sudo dscl . -delete /Groups/_switchboard_web 2>/dev/null || true
```

6. Inspect the existing `_switchboard` account and group:

```sh
dscl . -read /Users/_switchboard UniqueID PrimaryGroupID UserShell NFSHomeDirectory
dscl . -read /Groups/_switchboard PrimaryGroupID
```

SwitchBoard 1.0 reuses `_switchboard` automatically when `UniqueID` is between `300` and `499`, `PrimaryGroupID` matches `/Groups/_switchboard`, `UserShell` is `/usr/bin/false`, and `NFSHomeDirectory` is `/var/empty`. If any field differs, delete both records so SwitchBoard 1.0 creates a fresh account:

```sh
sudo dscl . -delete /Users/_switchboard
sudo dscl . -delete /Groups/_switchboard
```

## 4. Verify that this Mac is ready for SwitchBoard 1.0

Run these read-only checks to confirm every legacy artifact is gone:

```sh
ls -la /Library/LaunchDaemons/*switchboard* 2>/dev/null || echo "No SwitchBoard launchd plists"
ls -ld "/Library/Application Support/SwitchBoard" /usr/local/bin/switchboard /usr/local/bin/switchboard-installer 2>/dev/null || echo "Paths clear"
sudo lsof -nP -iTCP:7780 -sTCP:LISTEN || echo "Port 7780 free"
security find-certificate -a -c SwitchBoard /Library/Keychains/System.keychain || echo "System Keychain clean"
```

When all four checks report clean, proceed to [INSTALL.md](INSTALL.md).
