# NetScan Pro
**Cross-Platform Network & WiFi Security Scanner**

A vibe coded, zero-dependency network analysis tool written in Python 3.12+ with `tkinter`.

## Features
- **Host Scanner**: 
    - Auto-detects subnet and active interface.
    - **Real-time Progress Tracking**: Shows accurate percentage and host count.
    - **Smart Results**: Multithreaded Ping sweep & ARP resolution.
    - **Sortable Columns**: Click headers to sort by IP, MAC, Vendor, etc.
- **WiFi Scanner**: 
    - Lists available networks with **Signal Strength in dBm**.
    - Displays Security, Channel, and BSSID.
- **Modern UI**: 
    - "Clean Light" theme with blue accents.
    - Dynamic column resizing and responsive controls.
    - Context menus for quick data copying.
- **Data Export**: 
    - Export results to CSV for further analysis.

## Requirements
- Python 3.12+
- **OS**: Windows (Recommended) or Linux.
- **Permissions**: Some features (ARP parsing, WiFi scanning) work best with Admin/Root privileges locally.

## Usage
1. Run the application:
   ```bash
   python main.py
   ```
2. **Host Tab**: Select your interface and click "Start Scan".
3. **WiFi Tab**: Select your adapter and click "Scan WiFi".

## Project Structure
- `main.py`: Entry point and GUI.
- `core/`:
  - `network_scanner.py`: Networking logic & Threading.
  - `wifi_scanner.py`: WiFi parsing (netsh/nmcli).
  - `utils.py`: MacVendorLookup worker.
