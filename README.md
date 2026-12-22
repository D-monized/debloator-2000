# Debloator 2000

Finds and switches off NVIDIA, Microsoft and startup bloat on Windows, and shows which files are being written to your SSD. Every change is backed up first and can be undone.

## Updates

<!-- Newest first. Copy a block, change the date, and write what changed. -->

### v2.0.7 (2026-12-22)

- New notification, in the app and in Windows, when something you had off is turned on again. It names what is on, and which Windows, Microsoft, NVIDIA or other update came just before.
- It also watches settings that were already off before you used this app.
- The list of what you can apply and tweak is now at the top, so you see it right after a scan. Long lists scroll inside their own panel.

### v2.0.6 (2026-12-22)

- Clicking a Windows pop-up, like the one for a new version, now opens the app. It used to do nothing.
- Since v2.0.5, update notices list what changed, and crash and SSD warnings show the real numbers.

### v2.0.5 (2026-12-22)

- Update notices now list what changed, in the notification and before you install. After an update, a "What's new" note shows it once more.
- The app also looks for new versions every 30 minutes while it is open.
- Crash warnings count real crashes. Windows can log one crash twice, so two crashes could show as four.
- Older "GB a day" notifications now show what was really measured.
- Old "New version available" notifications go away by themselves.
- Coming from v2.0.2 or older? v2.0.4 also added switches that stop Chrome and Edge from downloading AI models, and removal of the retired Microsoft 365 People, Files and Calendar apps.

### v2.0.4 (2026-12-22)

- New changes: stop Chrome and Edge from downloading AI models to your PC (about 4 GB in Chrome) and delete the ones already there. Your call, because browser features that use them stop working.
- New change: remove the Microsoft 365 companion apps (People, Files, Calendar). Microsoft retired them this month but leaves them installed.
- With **Start with Windows** on, you now get a pop-up when a new version is out, without opening the app.
- Includes v2.0.3, which was not released separately: SSD checks show what was really written instead of a "GB per day" guess, and the heavy writing warning waits for a full hour of steady writing.

### v2.0.3 (2026-12-21)

- SSD numbers show what was really written, like "104 MB in 20 s". They used to turn a short burst into a scary "GB per day".
- The NVIDIA tab now says which company it is about.
- The heavy writing warning now waits for a full hour of steady writing and shows the real amount.

### v2.0.2 (2026-12-20)

- A motorcycle now rides along the progress bar.
- New **Stop** button for scans, checks and measurements. Applying changes cannot be stopped halfway, so your settings never end up half-changed.

### v2.0.1 (2026-12-20)

- Longer jobs show a progress bar with a percentage and the time left. The estimate learns from your own PC.

### v2.0.0 (2026-12-20)

- Now a real Windows program: one file, no scripts or browser window. Scans take seconds.
- **Updates from inside the app**: it looks for a new version when it opens and installs it after you confirm.
- **Notification bell** with a saved list, and Windows pop-ups you can switch off.
- **PC Health** looks for problems every 30 minutes: failing or full drives, crashes, antivirus off, settings that came back.
- **SSD Guard breakdown**: names the browser extension, website or memory use behind the writes, with fixes.
- New change: put unused Edge tabs to sleep after 15 minutes, which frees memory.
- Backups made by the older version still work.

### v1 (2026-12-20)

- Fixed the error "Cannot read properties of undefined" on PCs without a backup yet.
- Fixed broken notes and Block buttons in SSD Guard.
- New **Update now** button: the app checks GitHub when it opens and installs a new version after you confirm.
- The header shows your real graphics card instead of a virtual display, and NVIDIA changes are hidden on PCs without NVIDIA software.
- Renamed to Debloator 2000.
- New **Can apply** tab: everything you can still change, with advice and a button that selects only the safe ones.
- New **SSD Guard**: shows which files are written to your drives, can block plain log files, and warns you about heavy writing.
- Fixed Undo losing the original setting when a change was applied twice.
- Fixed Undo saying a removed app was back when it was not.
- Fixed scans failing after an unfinished backup.

## Download

**[Download Debloator-2000.exe](https://github.com/D-monized/debloator-2000/releases/latest/download/Debloator-2000.exe)**, put it in a folder where it can stay, open it and approve the admin prompt. The window opens and an icon stays in the tray.

The program is not signed, so Windows may say "Windows protected your PC". Choose **More info > Run anyway** only if you downloaded it from this page.

- **Scan my PC** lists what can be changed, with advice. Nothing changes until you press **Back up + apply** and confirm.
- **Check SSD writes** records real disk writes for 60 seconds, per file. It can block plain log files, never databases, Windows or security software.
- **Turned off** lists what is off now, with Undo.

Backups are in `Documents\PcFix-Backups` and `Documents\PcFix-SsdGuard`.

## Update

Press **Check for updates** at any time. The button changes to **Update now** when there is a new version, and shows what changed before you install. The download must match GitHub's fingerprint and pass its own check before it replaces the old program; the app then restarts by itself.

If you still use the older script version, download the program once. It finds your existing backups.

## Build it yourself

With [Rust](https://rustup.rs) and the Visual Studio C++ Build Tools: `cargo build --release`. The program is `target\release\debloator-2000.exe`. If the build fails in a deeply nested folder, move the project to a shorter path.

| File | What it does |
|---|---|
| `src/tweaks.rs` | What can be changed, and how to apply and undo it |
| `src/backup.rs` | Backups, undo, restore, before/after |
| `src/ssd.rs` | The SSD write check and log blocking |
| `src/breakdown.rs` | Names the extension, website or kind of data behind the writes, and what helps |
| `src/watch.rs` | Background problem check, every 30 minutes, and Start with Windows |
| `src/update.rs` | Updates from GitHub Releases |
| `src/ui.rs`, `src/tray.rs` | The window and the tray icon |
| `src/sys.rs` | Registry, services, file rules, counters |

Test: `cargo test`. Tests that really change Windows need an admin terminal: `cargo test admin_ -- --ignored --test-threads=1`

Make a release: raise the version in `Cargo.toml`, add an entry under Updates, push, then run `tools\release.ps1 -Publish`.

## Older script version

`Debloator 2000.cmd` starts the first version (PowerShell and a web page). It keeps working, but new features go into the program.

| File | What it does |
|---|---|
| `PcFix.ps1` | All checks and changes. Also works from the command line: `Get-Help .\PcFix.ps1 -Examples` |
| `PcFixHud.ps1` | Local web server (127.0.0.1 only) and tray icon |
| `hud.html` | The window |

Test: `powershell -ExecutionPolicy Bypass -File PcFix.ps1 -SelfTest`

## Limits

- Needs Windows 11 with Windows PowerShell 5.1 and an administrator account.
- Tested on one Windows 11 PC in English. Other Windows languages are untested.
- The Repo Guard panel needs a separate `repo-guard.ps1` in `%USERPROFILE%\.claude\hooks`.
