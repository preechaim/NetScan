# NetScan Pro
**Cross-Platform Network & WiFi Security Scanner**

A vibe coded, zero-dependency network analysis tool written in Python with `tkinter`.

## Features
- **Host Scanner**: 
    - Auto-detects subnet and active interface.
    - **Real-time Progress Tracking**: Shows accurate percentage and host count.
    - **Smart Results**: Multithreaded Ping sweep & ARP resolution. Devices that
      ignore ping are still found through the ARP table and discovery replies.
    - **Device Identification**: Name, Type and Model columns, worked out from
      mDNS/Bonjour, SSDP/UPnP, NetBIOS, the MAC vendor and the default gateway —
      see [Device identification](#device-identification).
    - **Offline Vendor Lookup**: Bundled IEEE registry (54,000+ prefixes); no
      network round-trip, no rate limit. Randomized "private" MACs are labelled
      as such instead of "Unknown Vendor".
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
| Device Name / Type / Model | Yes | Yes | Yes, see [note](#local-network-permission) |
| WiFi SSID / Signal / Channel / Security | `netsh` | `nmcli` | `system_profiler` |
| WiFi BSSID + Vendor | Yes | Yes | **No** |

## Device Identification

Each scan gathers evidence about every host and combines it:

| Signal | What it contributes |
| --- | --- |
| mDNS / DNS-SD (Bonjour) | The name the owner gave the device, advertised services (AirPlay, Cast, IPP, HomeKit, ...), and TXT records that often carry the exact model |
| SSDP / UPnP | `friendlyName`, manufacturer, model and device class of TVs, routers, consoles, NAS boxes and speakers |
| NetBIOS node status | Windows / Samba machine names |
| MAC vendor (offline IEEE registry) | Manufacturer, and a type guess for single-purpose vendors (Espressif, Hikvision, Epson, ...) |
| Randomized-MAC bit | Marks phones and laptops using a private Wi-Fi address |
| Default gateway | Marks the router |
| ARP table | Finds hosts that drop ICMP |

The rules live in `core/identify.py`; the most specific evidence wins, and a
blank Type means nothing conclusive was seen. All of it is standard library
code and none of it needs root. The identification phase adds about five
seconds after the ping sweep.

Vendor prefixes missing from the bundled registry fall back to the
macvendors.com API as before. Refresh the registry with
`python tools/update_oui.py` (the IEEE server is slow; allow several minutes).

## macOS Notes

### Local Network permission

macOS only lets an app talk to devices on the LAN once it has been granted
**Local Network** access, and a script inherits the setting of whatever
launched it (Terminal, iTerm, an IDE). Without it the ARP table reads as empty
and discovery probes are refused, so MACs, vendors and most names go missing.
NetScan says so in the status bar when it detects this. Fix it under
**System Settings → Privacy & Security → Local Network**.

Even when blocked, NetScan still browses Bonjour through the system `dns-sd`
tool, so devices that advertise services keep their names.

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
equally well. Verified with Homebrew Python 3.13 on Tk 9.0 and 9.1.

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
  - `network_scanner.py`: Ping sweep, ARP table, scan orchestration.
  - `discovery.py`: mDNS, SSDP/UPnP and NetBIOS probes.
  - `identify.py`: Rules that turn the evidence into Name / Type / Model.
  - `oui.py` + `data/oui.tsv`: Offline MAC vendor registry.
  - `wifi_scanner.py`: WiFi parsing (netsh/nmcli/system_profiler).
  - `utils.py`: MacVendorLookup (offline first, API fallback).
- `tools/update_oui.py`: Rebuilds the vendor registry from IEEE.
- `tests/`: `python -m unittest discover -s tests -t .`
