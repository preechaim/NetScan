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
        param = '-n' if self.os_type == 'Windows' else '-c'
        timeout_param = '-w' if self.os_type == 'Windows' else '-W'
        timeout_val = '500' if self.os_type == 'Windows' else '1' # Windows ms, Linux s

        # Build command
        # Windows: ping -n 1 -w 500 <ip>
        # Linux: ping -c 1 -W 1 <ip>
        cmd = ['ping', param, '1', timeout_param, timeout_val, ip]
        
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
            cmd = ['arp', '-a', ip]
            output = subprocess.check_output(cmd, encoding='utf-8', errors='ignore', creationflags=subprocess.CREATE_NO_WINDOW if self.os_type=='Windows' else 0)
            
            # Regex for MAC
            # Windows: "  192.168.1.1  00-11-22-33-44-55  dynamic"
            # Linux: "? (192.168.1.1) at 00:11:22:33:44:55 [ether] on eth0"
            search_mac = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", output)
            if search_mac:
                return search_mac.group().upper().replace("-", ":")
        except:
            pass
        return "Unknown"

    def _get_hostname(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return ""
