import subprocess
import platform
import plistlib
import re
import logging
from typing import List, Dict

logger = logging.getLogger("NetScan")

# macOS reports security as e.g. 'spairport_security_mode_wpa2_personal'
DARWIN_SECURITY_PREFIX = "spairport_security_mode_"


class WifiScanner:
    def __init__(self):
        self.os_type = platform.system()
        # Set by scan_networks() to explain platform limitations in the UI
        self.last_scan_note = ""

    def get_adapters(self) -> List[str]:
        """Returns list of WiFi adapter names."""
        adapters = []
        try:
            if self.os_type == 'Windows':
                output = subprocess.check_output(['netsh', 'wlan', 'show', 'interfaces'], encoding='utf-8', errors='ignore')
                for line in output.split('\n'):
                    if "Name" in line and ":" in line:
                         # Name                   : Wi-Fi
                         adapters.append(line.split(":")[1].strip())
            elif self.os_type == 'Linux':
                # Use /sys/class/net or nmcli
                try:
                    output = subprocess.check_output(['nmcli', '-t', '-f', 'DEVICE,TYPE', 'dev'], encoding='utf-8', errors='ignore')
                    for line in output.split('\n'):
                        # eth0:ethernet
                        # wlan0:wifi
                        if ":wifi" in line:
                            adapters.append(line.split(":")[0])
                except:
                    pass
            elif self.os_type == 'Darwin':
                # networksetup maps hardware ports to BSD device names:
                #   Hardware Port: Wi-Fi
                #   Device: en0
                output = subprocess.check_output(['networksetup', '-listallhardwareports'], encoding='utf-8', errors='ignore')
                is_wifi = False
                for line in output.split('\n'):
                    line = line.strip()
                    if line.startswith('Hardware Port:'):
                        port = line.split(':', 1)[1].strip()
                        is_wifi = port in ('Wi-Fi', 'AirPort')
                    elif line.startswith('Device:') and is_wifi:
                        adapters.append(line.split(':', 1)[1].strip())
                        is_wifi = False
        except Exception as e:
            logger.error(f"Error listing wifi adapters: {e}")
        
        return adapters

    def scan_networks(self, adapter: str) -> List[Dict]:
        """
        Scans for available WiFi networks.
        Returns list of dicts: SSID, BSSID, Signal, Channel, Security.
        """
        networks = []
        self.last_scan_note = ""
        
        if self.os_type == 'Windows':
            # netsh wlan show networks mode=bssid
            cmd = ['netsh', 'wlan', 'show', 'networks', 'mode=bssid']
            if adapter:
                cmd.extend(['interface=' + adapter])
            
            try:
                output = subprocess.check_output(cmd, encoding='utf-8', errors='ignore')
                networks = self._parse_windows_output(output)
            except Exception as e:
                logger.error(f"WiFi scan error: {e}")

        elif self.os_type == 'Linux':
            # nmcli -t -f SSID,BSSID,SIGNAL,CHAN,SECURITY dev wifi
            cmd = ['nmcli', '-t', '-f', 'SSID,BSSID,SIGNAL,CHAN,SECURITY', 'dev', 'wifi']
            if adapter:
                cmd.extend(['list', 'ifname', adapter])
            
            try:
                output = subprocess.check_output(cmd, encoding='utf-8', errors='ignore')
                networks = self._parse_linux_output(output)
            except Exception as e:
                logger.error(f"WiFi scan error: {e}")

        elif self.os_type == 'Darwin':
            try:
                networks = self._scan_darwin(adapter)
            except Exception as e:
                logger.error(f"WiFi scan error: {e}")
        
        return networks

    # --- macOS ---

    def _scan_darwin(self, adapter: str) -> List[Dict]:
        """Scan via system_profiler, the only unprivileged option on macOS.

        The `airport` CLI was removed in macOS 14.4 and `wdutil info` requires
        root, so no BSSIDs are available and that column is left blank. macOS
        also replaces SSIDs with '<redacted>' unless the running application
        holds Location Services permission.
        """
        # No encoding= here: plistlib needs the raw bytes.
        raw = subprocess.check_output(['system_profiler', '-xml', 'SPAirPortDataType'])
        data = plistlib.loads(raw)

        ifaces = []
        for block in data:
            for item in block.get('_items', []):
                ifaces.extend(item.get('spairport_airport_interfaces', []))

        target = None
        for iface in ifaces:
            # Skip AWDL/AirDrop pseudo-interfaces, which carry no scan results
            if 'spairport_airport_other_local_wireless_networks' not in iface:
                continue
            if not adapter or iface.get('_name') == adapter:
                target = iface
                break
        if target is None:
            self.last_scan_note = "No Wi-Fi scan results from system_profiler."
            return []

        networks = []
        current = target.get('spairport_current_network_information')
        if current and current.get('_name'):
            networks.append(self._parse_darwin_network(current))
        for entry in target.get('spairport_airport_other_local_wireless_networks', []):
            networks.append(self._parse_darwin_network(entry))

        if any(n['ssid'] == '<redacted>' for n in networks):
            self.last_scan_note = ("SSIDs hidden by macOS - grant Location Services "
                                   "permission to see network names.")
        elif networks:
            self.last_scan_note = "BSSID/Vendor unavailable on macOS."
        return networks

    @classmethod
    def _parse_darwin_network(cls, entry: Dict) -> Dict:
        # 'spairport_signal_noise': '-36 dBm / -93 dBm' -> '-36 dBm'
        signal = entry.get('spairport_signal_noise', '').split('/')[0].strip()

        # 'spairport_network_channel': '40 (5GHz, 80MHz)' -> '40',
        # matching the bare numbers Windows/Linux report so sorting stays numeric.
        channel = entry.get('spairport_network_channel', '')
        match = re.match(r"\s*(\d+)", channel)
        if match:
            channel = match.group(1)

        return {
            "ssid": entry.get('_name', ''),
            "bssid": "",  # Not exposed by system_profiler; see _scan_darwin
            "signal": signal,
            "channel": channel,
            "security": cls._prettify_security(entry.get('spairport_security_mode', '')),
        }

    @staticmethod
    def _prettify_security(mode: str) -> str:
        """'spairport_security_mode_wpa2_personal_mixed' -> 'WPA2 Personal Mixed'."""
        token = mode.replace(DARWIN_SECURITY_PREFIX, "")
        if not token or token in ("none", "open"):
            return "Open"
        return " ".join(
            w.upper() if w.startswith(("wpa", "wep", "eap")) else w.capitalize()
            for w in token.split("_")
        )

    def _parse_windows_output(self, output: str) -> List[Dict]:
        networks = []
        current_ssid = ""
        current_net = {}
        
        lines = output.split('\n')
        for line in lines:
            line = line.strip()
            if not line: continue
            
            parts = line.split(":", 1)
            if len(parts) < 2: 
                continue
                
            key = parts[0].strip()
            value = parts[1].strip()

            if key == "SSID":
                # SSID 1 : Name (Format is "SSID x : Name")
                # Wait, split(":", 1) on "SSID 1 : Name" gives key="SSID 1", val="Name"
                # But standard output is "SSID 1 : Name"
                # My previous logic: line.startswith("SSID")
                # "SSID 1" starts with SSID.
                current_ssid = value
            
            elif key.startswith("SSID"):
                 # Handle "SSID 1", "SSID 2" etc.
                 current_ssid = value

            elif key.startswith("BSSID"):
                if current_net:
                    networks.append(current_net)
                current_net = {
                    "ssid": current_ssid,
                    "bssid": value,
                    "signal": "",
                    "channel": "",
                    "security": ""
                }
            
            elif key == "Signal":
                if current_net:
                    try:
                        strength = int(value.replace("%", ""))
                        dbm = (strength / 2) - 100
                        current_net["signal"] = f"{int(dbm)} dBm"
                    except:
                        current_net["signal"] = value
                    
            elif key == "Channel":
                 if current_net:
                    current_net["channel"] = value
            
            elif key == "Authentication":
                 if current_net:
                    current_net["security"] = value
            
        return networks

    def _parse_linux_output(self, output: str) -> List[Dict]:
        networks = []
        # Format: SSID:BSSID:SIGNAL:CHAN:SECURITY
        
        lines = output.split('\n')
        for line in lines:
             line = line.strip()
             if not line: continue
             
             parts = line.split(":") 
             
             if len(parts) >= 10:
                 security = parts[-1]
                 channel = parts[-2]
                 signal_str = parts[-3]
                 
                 # Attempt conversion if signal is 0-100
                 try:
                     val = int(signal_str)
                     if val > 0:
                         dbm = (val / 2) - 100
                         signal = f"{int(dbm)} dBm"
                     else:
                         signal = f"{val} dBm"
                 except:
                     signal = signal_str

                 # BSSID parts: -9 to -3
                 bssid_parts = parts[-9:-3]
                 bssid = ":".join(bssid_parts).replace(r"\:", ":")
                 
                 # SSID: Everything before -9
                 ssid_parts = parts[:-9]
                 ssid = ":".join(ssid_parts).replace(r"\:", ":")
                 
                 networks.append({
                     "ssid": ssid,
                     "bssid": bssid,
                     "signal": signal,
                     "channel": channel,
                     "security": security
                 })
                 
        return networks
