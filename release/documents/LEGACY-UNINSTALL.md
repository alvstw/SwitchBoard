# Remove legacy SwitchBoard 0.3.x

SwitchBoard 1.0 uses a new installation layout and does not upgrade 0.3.x in place. To prevent conflicts, the SwitchBoard 1.0 installer stops if legacy `local.switchboard.*` services, the old `/usr/local/bin/switchboard` wrapper, or a listener on port `7780` are still present.

Follow this guide on any Mac running SwitchBoard 0.3.x before installing SwitchBoard 1.0.

## What to expect

- **Brief network interruption:** Unloading the legacy network engine pauses tunnelled traffic until you install and start SwitchBoard 1.0 (or start another proxy).
- **Backup first:** Save a private copy of your existing network configuration before removing legacy files so you can import it into SwitchBoard 1.0.
- **Two roles:** Each desktop user who trusted the legacy dashboard certificate removes that trust entry first (no `sudo`). An administrator then removes the legacy services and files with `sudo`.

## 1. Back up your existing network configuration

Your engine configuration holds private credentials. Save it only in a private folder owned by your account (`0700` directory, `0600` file), and never place it in a shared directory or Git repository.

If you do not already keep a copy outside `/Library/Application Support/SwitchBoard`, copy it now:

```sh
mkdir -m 0700 ~/switchboard-legacy-backup
sudo cp -p "/Library/Application Support/SwitchBoard/engine-home/config.yaml" ~/switchboard-legacy-backup/config.yaml
sudo chown "$(id -un)" ~/switchboard-legacy-backup/config.yaml
chmod 0600 ~/switchboard-legacy-backup/config.yaml
```

If your legacy setup stored its file under `/Library/Application Support/SwitchBoard/config/` instead, copy that file using the same private permissions. You will import this file into SwitchBoard 1.0 with `switchboard network config import`.

## 2. Remove legacy browser certificate trust for each desktop user

Run this step in every macOS desktop account that trusted the 0.3.x dashboard certificate while the legacy `switchboard` command is still installed. Do not use `sudo`.

1. Remove the legacy dashboard trust entry from the user's login keychain:

```sh
switchboard platform dashboard untrust
```

2. Confirm that no legacy SwitchBoard certificate remains in the login keychain:

```sh
security find-certificate -a -c SwitchBoard ~/Library/Keychains/login.keychain-db
```

The command should report that no matching certificate was found. If an older certificate remains, print its hash with `-Z` and delete it with `security delete-certificate -Z <HASH> ~/Library/Keychains/login.keychain-db`.

## 3. Remove legacy services and files

Use Option A if you still have your unzipped 0.3.x release folder. Use Option B if you no longer have the old installer.

### Option A: Use the 0.3.x installer

From your unzipped 0.3.x release folder, run:

```sh
sudo ./installer/switchboard-install uninstall --purge
```

This stops and removes the legacy background jobs, removes `/usr/local/bin/switchboard`, deletes `/Library/Application Support/SwitchBoard` and `/Library/Logs/SwitchBoard`, and removes `_switchboard` and `_switchboard_web`. Continue to Step 4.

### Option B: Remove legacy 0.3.x manually

Run these commands from an administrator account.

1. Unload all legacy background services. Unloading `local.switchboard.engine` stops the running engine and interrupts tunnelled traffic.

```sh
for label in local.switchboard.web local.switchboard.daemon local.switchboard.engine local.switchboard.mihomo local.switchboard.broker; do
	sudo launchctl bootout "system/$label" 2>/dev/null || true
done
```

2. Delete the legacy service definition files:

```sh
sudo rm -f \
	/Library/LaunchDaemons/local.switchboard.web.plist \
	/Library/LaunchDaemons/local.switchboard.daemon.plist \
	/Library/LaunchDaemons/local.switchboard.engine.plist \
	/Library/LaunchDaemons/local.switchboard.mihomo.plist \
	/Library/LaunchDaemons/local.switchboard.broker.plist
```

3. Verify that no legacy job, process, or listener on ports `7780` or `7781` remains active:

```sh
sudo launchctl list | grep switchboard || true
sudo lsof -nP -iTCP:7780 -iTCP:7781 -sTCP:LISTEN || true
ps -axo pid=,user=,comm= | grep -iE 'switchboard|mihomo' || true
```

Each command should print nothing. If an older `mihomo` process is still running, stop it cleanly with `sudo kill -TERM <PID>`.

4. Remove the legacy command, data directory, and logs:

```sh
sudo rm -f /usr/local/bin/switchboard
sudo rm -rf "/Library/Application Support/SwitchBoard" /Library/Logs/SwitchBoard
```

5. Delete the obsolete `_switchboard_web` account and group. SwitchBoard 1.0 no longer runs a separate web gateway account.

```sh
sudo dscl . -delete /Users/_switchboard_web 2>/dev/null || true
sudo dscl . -delete /Groups/_switchboard_web 2>/dev/null || true
```

6. Check whether the existing `_switchboard` account matches SwitchBoard 1.0 requirements:

```sh
dscl . -read /Users/_switchboard UniqueID PrimaryGroupID UserShell NFSHomeDirectory
dscl . -read /Groups/_switchboard PrimaryGroupID
```

SwitchBoard 1.0 reuses `_switchboard` automatically when `UniqueID` is between `300` and `499`, `PrimaryGroupID` matches `/Groups/_switchboard`, `UserShell` is `/usr/bin/false`, and `NFSHomeDirectory` is `/var/empty`. If any value differs, remove both records so SwitchBoard 1.0 creates a clean service account:

```sh
sudo dscl . -delete /Users/_switchboard
sudo dscl . -delete /Groups/_switchboard
```

## 4. Verify that this Mac is ready for SwitchBoard 1.0

Run these read-only checks to confirm every legacy artifact has been removed:

```sh
ls -la /Library/LaunchDaemons/*switchboard* 2>/dev/null || echo "No SwitchBoard launchd plists"
ls -ld "/Library/Application Support/SwitchBoard" /usr/local/bin/switchboard /usr/local/bin/switchboard-installer 2>/dev/null || echo "Paths clear"
sudo lsof -nP -iTCP:7780 -sTCP:LISTEN || echo "Port 7780 free"
security find-certificate -a -c SwitchBoard /Library/Keychains/System.keychain || echo "System Keychain clean"
```

Once all four checks report clean, proceed to [INSTALL.md](INSTALL.md).
