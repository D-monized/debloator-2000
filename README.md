# Debloator 2000

Finds and switches off NVIDIA, Microsoft and startup bloat on Windows, and shows which files are being written to your SSD. Every change is backed up first and can be undone.

## Updates

<!-- Newest first. Copy a block, change the date, and write what changed. -->

### 2026-12-20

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

## Run

Double-click `Debloator 2000.cmd` and approve the admin prompt. The window opens and an icon stays in the tray.

- **Scan my PC** lists what can be changed, with advice. Nothing changes until you press **Back up + apply** and confirm.
- **Check SSD writes** records real disk writes for 60 seconds, per file. It can block plain log files, never databases, Windows or security software.
- **Turned off** lists what is off now, with Undo.

Backups are in `Documents\PcFix-Backups` and `Documents\PcFix-SsdGuard`.

## Update

Press **Check for updates** (or **Update now** when it lights up). Every file is checked after downloading, the new version must pass its own test, and the old one is kept in `previous-version`. Copies from before this button existed need one manual download: **Code > Download ZIP**.

## Files

| File | What it does |
|---|---|
| `PcFix.ps1` | All checks and changes. Also works from the command line: `Get-Help .\PcFix.ps1 -Examples` |
| `PcFixHud.ps1` | Local web server (127.0.0.1 only) and tray icon |
| `hud.html` | The window |

Test: `powershell -ExecutionPolicy Bypass -File PcFix.ps1 -SelfTest`

## Limits

- Needs Windows 11 with Windows PowerShell 5.1 and an administrator account.
- The disk counters use English names, so Before/After and the write warning may not work on other Windows languages.
- The Repo Guard panel needs a separate `repo-guard.ps1` in `%USERPROFILE%\.claude\hooks`.
