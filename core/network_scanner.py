import socket
import subprocess
import threading
import re
import platform
import logging
from typing import List, Dict, Optional
import ipaddress

logger = logging.getLogger("NetScan")

class NetworkScanner:
    def __init__(self):
        self.host_list = []
        self.is_scanning = False
        self.stop_event = threading.Event()
        self.os_type = platform.system()

    def get_interfaces(self) -> List[Dict[str, str]]:
        """
        Returns a list of interfaces with 'name', 'ip', 'netmask'.
        Uses command parsing to avoid dependencies.
        """
        interfaces = []
        if self.os_type == "Windows":
            # Parse ipconfig
            try:
                output = subprocess.check_output("ipconfig", encoding="utf-8", errors="ignore")
                current_adapter = None
                for line in output.split("\n"):
                    line = line.strip()
                    if not line: continue
                    
                    if line.endswith(":") and "adapter" in line:
                        current_adapter = line.rstrip(":")
                        continue

                    if current_adapter:
                        if "IPv4 Address" in line:
                            # IPv4 Address. . . . . . . . . . . : 192.168.1.5
                            parts = line.split(":")
                            if len(parts) > 1:
                                ip = parts[1].strip().replace("(Preferred)", "").strip()
                                # Store temporarily, need subnet mask
                                interfaces.append({"name": current_adapter, "ip": ip, "netmask": "255.255.255.0"}) # Default if missing
                        elif "Subnet Mask" in line:
                            parts = line.split(":")
                            if len(parts) > 1 and interfaces:
                                if interfaces[-1]["name"] == current_adapter:
                                    interfaces[-1]["netmask"] = parts[1].strip()
            except Exception as e:
                logger.error(f"Error parsing ipconfig: {e}")

        elif self.os_type == "Linux":
            # Parse ip -4 addr
            try:
                output = subprocess.check_output(["ip", "-4", "addr"], encoding="utf-8", errors="ignore")
                # 2: eth0: <BROADCAST...> ... inet 192.168.1.5/24 ...
                for line in output.split("\n"):
                    line = line.strip()
                    if line.startswith("inet "):
                        parts = line.split()
                        if len(parts) >= 2:
                            cidr = parts[1]
                            if "/" in cidr:
                                ip, prefix = cidr.split("/")
                                if ip != "127.0.0.1":
                                    # Convert prefix to netmask
                                    netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
                                    # Name is usually at end or after 'global'
                                    name = parts[-1] 
                                    interfaces.append({"name": name, "ip": ip, "netmask": netmask})
            except Exception as e:
                logger.error(f"Error parsing ip addr: {e}")

        elif self.os_type == "Darwin":
            # Parse ifconfig. macOS has no `ip` command, and its `ipconfig`
            # is an unrelated DHCP tool, not the Windows one.
            try:
                output = subprocess.check_output(["ifconfig"], encoding="utf-8", errors="ignore")
                name = None
                skip = False
                for line in output.split("\n"):
                    if not line:
                        continue

                    if not line[0].isspace():
                        # en0: flags=8863<UP,BROADCAST,SMART,RUNNING,...> mtu 1500
                        name = line.split(":")[0]
                        # Loopback and point-to-point (VPN) links have no sweepable subnet
                        skip = "LOOPBACK" in line or "POINTOPOINT" in line
                        continue

                    line = line.strip()
                    if skip or not line.startswith("inet "):
                        continue

                    # inet 192.168.1.17 netmask 0xffffff00 broadcast 192.168.1.255
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    ip = parts[1]
                    netmask = "255.255.255.0"  # Default if missing
                    if "netmask" in parts:
                        idx = parts.index("netmask") + 1
                        if idx < len(parts):
                            raw = parts[idx]
                            # macOS prints the mask in hex: 0xffffff00
                            if raw.lower().startswith("0x"):
                                netmask = str(ipaddress.IPv4Address(int(raw, 16)))
                            else:
                                netmask = raw
                    interfaces.append({"name": name, "ip": ip, "netmask": netmask})
            except Exception as e:
                logger.error(f"Error parsing ifconfig: {e}")
        
        return interfaces

    def scan_subnet(self, ip: str, netmask: str, callback=None, progress_callback=None):
        """
        Scans the subnet defined by ip/netmask.
        callback(host_dict) is called for each found host.
        progress_callback(current, total) is called for progress updates.
        """
        self.is_scanning = True
        self.stop_event.clear()
        self.host_list = []

        try:
            # Create Network Object
            net = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
            hosts = list(net.hosts())
            total_hosts = len(hosts)
        except ValueError as e:
            logger.error(f"Invalid network: {e}")
            self.is_scanning = False
            return

        # Setup Thread Pool
        # For performance, we limit max threads
        max_threads = 10
        active_threads = []
        
        # We need a way to process results
        hosts_found = []
        
        # Thread-safe counter for progress
        processed_count = 0
        lock = threading.Lock()

        def ping_worker(host_ip):
            if self.stop_event.is_set():
                return
            
            is_up = self._ping(str(host_ip))
            if is_up:
                mac = self._get_mac(str(host_ip))
                data = {
                    "ip": str(host_ip), 
                    "mac": mac, 
                    "hostname": self._get_hostname(str(host_ip))
                }
                hosts_found.append(data)
                if callback:
                    callback(data)
            
            # Update Progress
            nonlocal processed_count
            with lock:
                processed_count += 1
                if progress_callback:
                    progress_callback(processed_count, total_hosts)

        # Iterate hosts
        # Simple chunking for threading
        for i, host in enumerate(hosts):
            if self.stop_event.is_set():
                break
            
            t = threading.Thread(target=ping_worker, args=(host,))
            t.start()
            active_threads.append(t)

            # Limit concurrent threads
            if len(active_threads) >= max_threads:
                for t in active_threads:
                    t.join()
                active_threads = []

        # Cleanup remaining
        for t in active_threads:
            t.join()

        self.is_scanning = False

    def stop_scan(self):
        self.stop_event.set()

    def _ping(self, ip: str) -> bool:
        # Windows: ping -n 1 -w 500 <ip>      (-w is ms)
        # Linux:   ping -c 1 -W 1 <ip>        (-W is seconds)
        # macOS:   ping -c 1 -t 1 <ip>        (-W is ms here; -t bounds the whole
        #                                      run in seconds. -t is TTL on Linux,
        #                                      so the two must not share a branch.)
        if self.os_type == 'Windows':
            cmd = ['ping', '-n', '1', '-w', '500', ip]
        elif self.os_type == 'Darwin':
            cmd = ['ping', '-c', '1', '-t', '1', ip]
        else:
            cmd = ['ping', '-c', '1', '-W', '1', ip]
        
        try:
            # CREATE_NO_WINDOW for Windows to avoid console popups
            startupinfo = None
            if self.os_type == 'Windows':
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            
            result = subprocess.call(
                cmd, 
                stdout=subprocess.DEVNULL, 
                stderr=subprocess.DEVNULL, 
                startupinfo=startupinfo
            )
            return result == 0
        except Exception:
            return False

    def _get_mac(self, ip: str) -> str:
        # Parse arp -a output
        # This is inefficient to call for every host, normally we call 'arp -a' once at the end
        # But for real-time updates, we can try to call it specific to the IP or parse full table.
        # Let's parse full table once per found host? No, that's heavy.
        # Better: run arp -a <ip>
        
        try:
            # macOS arp rejects `-a <host>` with a usage error; it wants `-n <host>`.
            cmd = ['arp', '-n', ip] if self.os_type == 'Darwin' else ['arp', '-a', ip]
            output = subprocess.check_output(cmd, encoding='utf-8', errors='ignore', creationflags=subprocess.CREATE_NO_WINDOW if self.os_type=='Windows' else 0)
            
            # Regex for MAC
            # Windows: "  192.168.1.1  00-11-22-33-44-55  dynamic"
            # Linux: "? (192.168.1.1) at 00:11:22:33:44:55 [ether] on eth0"
            # macOS: "? (192.168.1.1) at e8:1:8d:2d:ec:45 on en0 ifscope [ethernet]"
            #        -- note macOS strips leading zeros, so octets may be 1 digit.
            search_mac = re.search(r"(?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}", output)
            if search_mac:
                return self._normalize_mac(search_mac.group())
        except:
            pass
        return "Unknown"

    @staticmethod
    def _normalize_mac(mac: str) -> str:
        """Pad zero-stripped octets back to AA:BB:CC:DD:EE:FF form.

        macOS prints 'e8:1:8d:2d:ec:45'. The vendor cache and the macvendors
        API both key on the padded form, so normalize at the source.
        """
        return ":".join(o.zfill(2).upper() for o in re.split(r"[:-]", mac))

    def _get_hostname(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ""
