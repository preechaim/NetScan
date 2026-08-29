# NetScan Pro
**Cross-Platform Network & WiFi Security Scanner**

A vibe coded, zero-dependency network analysis tool written in Python with `tkinter`.

## Features
- **Host Scanner**: 
    - Auto-detects subnet and active interface.
    - **Real-time Progress Tracking**: Shows accurate percentage and host count.
    - **Smart Results**: Multithreaded Ping sweep & ARP resolution.
    - **Sortable Columns**: Click headers to sort by IP, MAC, Vendor, etc.
- **WiFi Scanner**: 
    - Lists available networks with **Signal Strength in dBm**.
    - Displays Security, Channel, and BSSID (BSSID on Windows/Linux only — see [macOS notes](#macos-notes)).
- **Modern UI**: 
    - "Clean Light" theme with blue accents.
    - Dynamic column resizing and responsive controls.
    - Context menus for quick data copying.
- **Data Export**: 
    - Export results to CSV for further analysis.

## Requirements
- Python 3.9 or newer. No third-party packages; `tkinter` must be available.
- **Tk 8.6 or newer.** On macOS this rules out Apple's `/usr/bin/python3` — see
  [macOS notes](#macos-notes). Check with
  `python3 -c "import tkinter; print(tkinter.TkVersion)"`.
- **OS**: Windows, Linux, or macOS.
- **Permissions**: Some features (ARP parsing, WiFi scanning) work best with Admin/Root privileges locally.

### Platform Support

| Capability | Windows | Linux | macOS |
| --- | :---: | :---: | :---: |
| Interface detection | `ipconfig` | `ip addr` | `ifconfig` |
| Host sweep (IP / MAC / Hostname / Vendor) | Yes | Yes | Yes |
| WiFi SSID / Signal / Channel / Security | `netsh` | `nmcli` | `system_profiler` |
| WiFi BSSID + Vendor | Yes | Yes | **No** |

## macOS Notes

Host scanning is fully supported. The WiFi tab has two limitations imposed by the OS,
not by this tool:

- **BSSID and Vendor columns are always blank.** No unprivileged macOS command reports
  BSSIDs: the `airport` CLI was removed in macOS 14.4, and `wdutil info` requires root.
  Exposing them would mean taking a PyObjC/CoreWLAN dependency, which would break the
  zero-dependency design.
- **Network names may appear as `<redacted>`.** macOS withholds SSIDs from processes
  without Location Services permission. Grant it to whichever app runs NetScan (your
  terminal, or the bundled `.app`) under **System Settings → Privacy & Security →
  Location Services**. The status bar tells you when this is the cause.

A WiFi scan takes roughly 5 seconds on macOS, since `system_profiler` is slower than
`netsh`/`nmcli`. It runs on a worker thread, so the UI stays responsive.

### Do not use Apple's `/usr/bin/python3`

Its `tkinter` is backed by Tk 8.5.9 (2010), whose drawing pipeline no longer
works on current macOS: **the window opens completely blank.** The title bar and
native `tk.Button`s appear, but everything Tk renders itself — frame
backgrounds, labels, entries, canvas items, and every ttk widget — draws
nothing. Resizing does not recover it, and no application-level workaround
exists. `tk.Menu.post()` also fails there with an empty `TclError`, and
`root.update()` never returns. NetScan prints a warning at startup when it
detects Tk older than 8.6.

Install a Python with a modern Tk instead:

```bash
brew install python-tk@3.13
python3.13 main.py
```

A [python.org](https://www.python.org/downloads/macos/) installer (Tk 8.6) works
equally well. Verified on macOS 26.5 with Homebrew Python 3.13 / Tk 9.0.

The context menu is bound to both `<Button-2>` and `<Button-3>`, since Aqua and
X11 number the mouse buttons differently, and it is drawn as a small `Toplevel`
rather than a `tk.Menu`. Dismiss it by picking an entry, clicking elsewhere, or
pressing Escape.

## Usage
1. Run the application:
   ```bash
   python main.py        # Windows / Linux
   python3.13 main.py    # macOS, via `brew install python-tk@3.13`
   ```
2. **Host Tab**: Select your interface and click "Start Scan".
3. **WiFi Tab**: Select your adapter and click "Scan WiFi".

## Project Structure
- `main.py`: Entry point and GUI.
- `core/`:
  - `network_scanner.py`: Networking logic & Threading.
  - `wifi_scanner.py`: WiFi parsing (netsh/nmcli/system_profiler).
  - `utils.py`: MacVendorLookup worker.
