import subprocess
import platform
import re
import logging
from typing import List, Dict

logger = logging.getLogger("NetScan")

class WifiScanner:
    def __init__(self):
        self.os_type = platform.system()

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
        except Exception as e:
            logger.error(f"Error listing wifi adapters: {e}")
        
        return adapters

    def scan_networks(self, adapter: str) -> List[Dict]:
        """
        Scans for available WiFi networks.
        Returns list of dicts: SSID, BSSID, Signal, Channel, Security.
        """
        networks = []
        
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
        
        return networks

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
