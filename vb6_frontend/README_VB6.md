# An AV — VB6 Front-End

This folder contains the Visual Basic 6 desktop client for An AV.
VB6 cannot host YARA, `pefile`, `psutil`, `watchdog` or Python threads directly,
so the application uses a two-process design:

```text
+---------------------------+        localhost HTTP + token        +---------------------------+
|  VB6 GUI (this folder)    |  <-------------------------------->  |  Python engine            |
|  - aqua-glass dashboard         |      127.0.0.1, flat text API        |  bridge_server.py         |
|  - tray icon / toast      |                                      |  core/*.py, database/*.py |
|  - scan controls          |                                      |  YARA, pefile, psutil     |
|  - quarantine / shields   |                                      |  watchdog, VirusTotal     |
+---------------------------+                                      +---------------------------+
```

The VB6 process starts `pythonw.exe bridge_server.py` with a random token and its
own PID. The bridge binds to `127.0.0.1` only, rejects requests without the
token, and exits automatically when the VB6 process disappears. All scanning,
quarantine, shield and threat-intelligence logic remains in the Python engine;
the VB6 code is the native Windows shell and control surface.

## 1. Requirements

- Windows with Visual Basic 6.0 (SP6 recommended).
- Python 3.11 or newer installed. The 64-bit build is fine even though VB6 is
  32-bit, because the engine runs as a separate process.
- Python packages from the project root:

```bat
pip install -r requirements.txt
```

The bridge needs no VB6 COM references. It uses late-bound `MSXML2.XMLHTTP` and
`WScript.Shell`, both present on standard Windows installations.

## 2. Files

```text
vb6_frontend/
├── AnAV.vbp   VB6 project
├── frmMain.frm             main window, sidebar, all pages
├── frmToast.frm            bottom-right toast notification
├── frmAlert.frm            startup Allow/Block and critical alert dialog
├── clsCtl.cls              button click router
├── clsToggle.cls           shield toggle router
├── modMain.bas             constants, colors, INI helpers, paths
├── modApi.bas              HTTP client, URL encoding, key=value parser
├── modConfig.bas           engine path/port discovery
├── modProcess.bas          starts/stops the Python bridge
├── modBrowse.bas           file and folder pickers
├── modTray.bas             Shell_NotifyIcon tray icon and menu
├── modUi.bas               runtime aqua-glass control factory
└── vb6_config.ini          local engine configuration
```

The Python side lives one level up:

```text
bridge_server.py            local HTTP bridge (new)
config.py
main.py
core/
database/
data/
requirements.txt
```

## 3. Build and run

1. Install the Python dependencies:

```bat
cd C:\path\to\ANAv
pip install -r requirements.txt
```

2. Open `vb6_frontend\AnAV.vbp` in VB6.

3. Check `vb6_config.ini`:

```ini
[engine]
python=pythonw.exe
script=
port=8765

[ui]
start_minimized=0
close_to_tray=1
```

- `python` can be a full path, for example
  `C:\Users\you\AppData\Local\Programs\Python\Python312\pythonw.exe`.
- `script` may be left empty. The client then looks for
  `..\bridge_server.py`, `.\bridge_server.py`, then `.\engine\bridge_server.py`.
- Change `port` if another program already uses 8765.

4. Press **F5** in VB6, or choose **File > Make AnAVVB6.exe**.
   Keep `vb6_config.ini` next to the executable. The Python project can stay
   next to the executable or be referenced with an absolute `script` path.

   The compiled EXE carries the publisher metadata from `AnAV.vbp`
   (`VersionCompanyName`, `VersionFileDescription`, `VersionProductName`, and
   `VersionLegalCopyright`). To show a trusted publisher in UAC/SmartScreen,
   sign the EXE with a code-signing certificate; see
   `installer\sign-windows.ps1` and the Windows build section in the root
   `README.md`.

5. On first start the title bar shows `Engine: starting...`. When the bridge
   answers `/api/ping.txt`, it changes to `Engine: connected` and the dashboard
   begins updating every 1.5 seconds.

## 4. Configuration

### VirusTotal

Open **Settings**, paste the API key, tick **Enable lookups**, then click
**Save all settings** and **Test**. The key is stored in the Python
`config.json`, not in the VB6 source. Lookups are cached in SQLite and
rate-limited by the engine.

### Scan tuning

The Settings page controls worker threads, maximum file size, deep
heuristics/YARA, auto-quarantine, signature/YARA update URLs, update cadence,
scan exclusions, close-to-tray, desktop notifications and start minimised.

### Engine path

If VB6 reports `bridge_server.py was not found`, set an absolute path:

```ini
[engine]
script=C:\path\to\ANAv\bridge_server.py
python=C:\path\to\Python\pythonw.exe
```

## 5. Feature map

| Feature | VB6 page | Engine module |
|---|---|---|
| Dashboard, statistics, shield toggles | Dashboard | `core/scanner.py`, shields |
| Quick / full / custom / boot scan | Scan | `core/scanner.py` |
| SHA-256 signatures, heuristics, PE, YARA | Scan / Logs | `core/detector.py` |
| Real-time and download guard | Shields | `core/realtime.py` |
| Quarantine restore/delete | Quarantine | `core/quarantine.py` |
| VirusTotal v3 + cache | Settings | `core/cloud_lookup.py` |
| USB auto-scan | Shields | `core/usb_guard.py` |
| Canary / ransomware shield | Shields | `core/ransomware_shield.py` |
| Registry and hosts guard | Shields | `core/persistence_guard.py` |
| Camera/microphone monitor | Shields | `core/privacy_guard.py` |
| Network and IP blacklist | Network | `core/network_monitor.py` |
| Scheduled scans and updates | Settings | `core/scheduler.py` |
| ClamAV database update/import | Settings / Database (new) | `core/clamav.py` |
| Smadav metadata and hash-list import | Database (new) | `core/smadav.py` |
| Application update check | Settings | `core/app_update.py` |
| File shredder and junk cleaner | Tools | `core/tools.py` |
| Detection history | Logs | `database/db_manager.py` |
| Tray icon, toast, Allow/Block | All pages | VB6 modules |

### Database and ClamAV endpoints

The new Database page in the Python UI uses these token-protected endpoints;
the same endpoints are available to a VB6 screen if you add one:

```text
GET  /api/clamav.txt            ClamAV engine, database files, imported count
GET  /api/smadav.txt            Smadav install, .loov metadata, imported count
GET  /api/app/update/check      latest GitHub release + installer metadata
POST /api/update/signatures     refresh local JSON signatures
POST /api/update/yara           refresh YARA rules
POST /api/update/clamav         start freshclam or CVD download in background
POST /api/clamav/import         path=<local .cvd/.cld/.hdb/.hsb/...>
POST /api/clamav/purge          remove imported ClamAV hashes
POST /api/smadav/import         path=<local JSON/CSV/TXT hash list>
```

`/api/update/clamav` returns immediately; poll `/api/clamav.txt` or the event
stream for `clamav_update_finished`. `/api/smadav/import` also returns
immediately; poll `/api/smadav.txt` or wait for `smadav_import_finished`.

## 6. Safe testing

Use harmless test files and a temporary data directory while testing.

### EICAR

```bat
echo X5O!P%%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H* > eicar.com
```

Scan the folder from **Scan > Custom**, or drop the file into a watched folder
with real-time protection enabled. The engine quarantines it and the VB6 client
shows a toast.

### Canary tamper

Open **Shields > Simulate tamper**. The engine writes random bytes to a canary
file; the shield should emit a critical event. The VB6 client shows a modal
alert and a tray balloon. This is a safe behaviour test because it only touches
the engine's own canary file.

### Hosts shield

With administrator rights, add a harmless test line to the hosts file and wait
for the poll interval. The engine raises `hosts_modified`; the VB6 client shows
an alert. Use **Shields > Restore hosts** to put the clean copy back.

### USB guard

Insert a removable drive. The VB6 client asks whether to scan it. You can also
use **Shields > Scan USB drives** and pick the drive folder. The engine blocks
`autorun.inf` and suspicious `.lnk` files.

### Network blacklist

Add a test IP to `data/ip_blacklist.txt`, then **Network > Reload blacklist**.
If a process connects to it, the engine emits `network_blacklist` and the VB6
client shows a critical alert. Do not test against real malicious addresses.

### Quarantine

After an EICAR detection, select the row in **Quarantine** and use **Restore
selected**. The engine verifies the SHA-256 before writing the file back. Then
rescan and use **Delete permanently** to test the overwrite path.

### Application update

Open **Settings > Application update** and click **Check app update**. The
bridge compares the installed version with the latest GitHub release and shows
the available version. On Windows, the Python UI can download and verify the
installer; the VB6 client opens the release page for the manual installer.

### Shredder and cleaner

Create a disposable text file, choose it in **Tools**, select 3 passes and
click **Shred permanently**. For the cleaner, use **Scan for junk** first and
only clean categories you intend to remove.

## 7. Security notes

- The bridge listens on `127.0.0.1` only.
- Every request must carry the random `X-AV-Token` generated at startup.
- The token is passed on the command line to the child process. On a shared
  Windows machine, other users may be able to read process command lines. Run
  the application under the intended user account and do not expose port 8765.
- The bridge watches its parent PID and exits when VB6 closes or crashes.
- The engine keeps its own SQLite database, quarantine vault and configuration
  in the Python user-data directory. The VB6 client never stores the
  VirusTotal key.
- Registry HKLM writes, hosts restore and full connection listings require
  administrator rights. Without elevation the engine reports a normal warning
  and the VB6 client keeps running.

## 8. Troubleshooting

| Symptom | Fix |
|---|---|
| `Engine: failed to start` | Check `python` in `vb6_config.ini`; run `pythonw.exe bridge_server.py --port 8765` manually to see the error. |
| `bridge_server.py was not found` | Set `[engine] script` to the absolute path. |
| `HTTP 401` in the status line | The token did not match. Restart the client so it launches a fresh bridge. |
| Port already in use | Change `port` in `vb6_config.ini`; both sides use the same value. |
| Tray icon missing | `Shell_NotifyIcon` can fail in some locked-down sessions; the window still works. |
| `MSXML is not available` | Install/repair MSXML 6.0, or use a Windows build that includes it. |
| No shields start | Check the engine log; `watchdog`, `psutil`, `yara-python` and `pefile` must be installed. |
| `User-defined type not defined` in VB6 | Make sure the project references the default `Visual Basic objects and procedures`; the code uses `VB.Frame`, `VB.Label` and similar intrinsic types. |

## 9. Why this design

VB6 has no native threading, no YARA binding, no `pefile`, no `psutil` and no
portable watchdog API. Re-implementing those engines in VB6 would lose the
multi-layer detection and the tested Python behaviour. Keeping the engine in
Python preserves every feature while the VB6 layer provides the native Windows
desktop experience: a real Win32 window, tray icon, balloon notifications,
common file dialogs and a compact single-EXE UI. The HTTP bridge is deliberately
small, local-only and token-protected so the boundary is easy to audit.
