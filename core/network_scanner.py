import os
import socket
import subprocess
import threading
import re
import platform
import logging
from typing import List, Dict, Optional
import ipaddress

from core import discovery, oui
from core.identify import identify

logger = logging.getLogger("NetScan")

class NetworkScanner:
    def __init__(self):
        self.host_list = []
        self.is_scanning = False
        self.last_scan_note = ""
        self._rdns_unavailable = False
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

    def scan_subnet(self, ip: str, netmask: str, callback=None, progress_callback=None,
                    status_callback=None):
        """
        Scans the subnet defined by ip/netmask.

        callback(host_dict) is called when a host is found, and again for the
        same IP once more has been learned about it -- callers should treat it
        as an upsert keyed on host_dict['ip'].
        progress_callback(current, total) is called for progress updates.
        status_callback(text) is called when the scan enters a new phase.

        A host dict always has 'ip', 'mac', 'vendor', 'hostname', 'name',
        'type' and 'model'; see core/identify.py for the evidence keys.
        """
        self.is_scanning = True
        self.stop_event.clear()
        self.host_list = []
        self.last_scan_note = ""
        self._rdns_unavailable = False
        notes = []

        try:
            # Create Network Object
            net = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
            hosts = list(net.hosts())
            total_hosts = len(hosts)
        except ValueError as e:
            logger.error(f"Invalid network: {e}")
            self.is_scanning = False
            return

        found = {}  # ip -> host dict
        lock = threading.Lock()
        gateway = self.get_default_gateway()

        def add_host(host_ip: str, mac: str, hostname: str = ""):
            """Register a newly seen host and announce it. Idempotent."""
            with lock:
                if host_ip in found:
                    return
                data = self._new_host(host_ip, mac, hostname)
                data["is_self"] = host_ip == ip
                data["is_gateway"] = host_ip == gateway
                found[host_ip] = data
                self.host_list.append(data)
            identify(data)
            if callback:
                callback(data)

        # mDNS and SSDP only need a few seconds and do not depend on the
        # sweep, so they run alongside it.
        passive = {"mdns": {}, "ssdp": {}}

        def run(key, func, *args, **kwargs):
            try:
                passive[key] = func(*args, stop_event=self.stop_event, notes=notes, **kwargs)
            except Exception as e:
                logger.error(f"{key} discovery failed: {e}")

        discovery_threads = [
            threading.Thread(target=run, args=("mdns", discovery.scan_mdns, ip), daemon=True),
            threading.Thread(target=run, args=("ssdp", discovery.scan_ssdp, ip), daemon=True),
        ]
        for t in discovery_threads:
            t.start()

        # Setup Thread Pool
        # For performance, we limit max threads
        max_threads = 10
        active_threads = []

        # Thread-safe counter for progress
        processed_count = 0

        def ping_worker(host_ip):
            if self.stop_event.is_set():
                return

            is_up = self._ping(str(host_ip))
            if is_up:
                add_host(str(host_ip), self._get_mac(str(host_ip)),
                         self._get_hostname(str(host_ip)))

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
        for t in discovery_threads:
            t.join()

        if not self.stop_event.is_set():
            if status_callback:
                status_callback("Identifying devices...")
            self._identify_hosts(ip, net, found, passive, add_host, callback, notes)
        if "blocked" in notes:
            self.last_scan_note = discovery.BLOCKED_NOTE

        self.is_scanning = False

    def _identify_hosts(self, local_ip, net, found, passive, add_host, callback, notes):
        """Post-sweep phase: pick up silent hosts, then name everything."""

        def in_subnet(addr):
            return (discovery.in_network(addr, net)
                    and addr not in (str(net.network_address), str(net.broadcast_address)))

        # Hosts that drop ICMP still had to answer ARP when we pinged them, so
        # the OS neighbour table lists machines the sweep itself missed.
        arp = self._read_arp_table()
        if not arp and self.os_type == 'Darwin' and "blocked" not in notes:
            # A Mac always has at least its gateway in the table. macOS hands
            # an empty one to processes without Local Network access.
            notes.append("blocked")
        for addr, mac in arp.items():
            if in_subnet(addr):
                add_host(addr, mac)
        # Anything that answered a discovery probe is evidently alive too.
        for addr in list(passive["mdns"]) + list(passive["ssdp"]):
            if in_subnet(addr):
                add_host(addr, arp.get(addr, "Unknown"))

        if self.stop_event.is_set():
            return

        # Second pass, now that the host list is known: ask each address for
        # its mDNS name and its NetBIOS name.
        targets = sorted(found)
        extra = {"mdns": {}, "netbios": {}}

        def run(key, func, *args, **kwargs):
            try:
                extra[key] = func(*args, stop_event=self.stop_event, **kwargs)
            except Exception as e:
                logger.error(f"{key} discovery failed: {e}")

        threads = [
            threading.Thread(target=run, args=("mdns", discovery.scan_mdns, local_ip),
                             kwargs={"duration": 2.5, "reverse_ips": targets}, daemon=True),
            threading.Thread(target=run, args=("netbios", discovery.scan_netbios, targets),
                             kwargs={"local_ip": local_ip}, daemon=True),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        mdns = self._merge_mdns(passive["mdns"], extra["mdns"])
        for addr in mdns:
            if in_subnet(addr):
                add_host(addr, "Unknown")

        # Replies to the probes above populate the neighbour table further.
        arp = self._read_arp_table()

        for addr, host in list(found.items()):
            if host["mac"] == "Unknown" and addr in arp:
                host["mac"] = arp[addr]
                host["randomized"] = oui.is_randomized(host["mac"])
                host["vendor"] = self._vendor_for(host["mac"])
            if host.get("is_self") and not host["hostname"]:
                host["hostname"] = socket.gethostname()
            host["mdns"] = mdns.get(addr)
            host["upnp"] = passive["ssdp"].get(addr)
            host["netbios"] = extra["netbios"].get(addr)
            identify(host)
            if callback:
                callback(host)

    @staticmethod
    def _merge_mdns(first: dict, second: dict) -> dict:
        merged = {}
        for source in (first, second):
            for addr, info in source.items():
                target = merged.setdefault(
                    addr, {"names": [], "hostname": "", "services": set(), "txt": {}})
                for name in info["names"]:
                    if name not in target["names"]:
                        target["names"].append(name)
                target["hostname"] = target["hostname"] or info["hostname"]
                target["services"] |= info["services"]
                for key, value in info["txt"].items():
                    target["txt"].setdefault(key, value)
        return merged

    @staticmethod
    def _vendor_for(mac: str) -> str:
        if oui.is_randomized(mac):
            return oui.PRIVATE_ADDRESS
        return oui.lookup(mac)

    def _new_host(self, ip: str, mac: str, hostname: str = "") -> dict:
        return {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "vendor": self._vendor_for(mac),
            "randomized": oui.is_randomized(mac),
            "name": "",
            "type": "",
            "model": "",
        }

    def get_default_gateway(self) -> str:
        """IP of the default route's next hop, or '' if it cannot be determined."""
        try:
            flags = subprocess.CREATE_NO_WINDOW if self.os_type == 'Windows' else 0
            if self.os_type == 'Darwin':
                output = subprocess.check_output(['route', '-n', 'get', 'default'], encoding='utf-8',
                                                 errors='ignore', stderr=subprocess.DEVNULL)
                match = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", output)
            elif self.os_type == 'Windows':
                output = subprocess.check_output(['route', 'print', '-4', '0.0.0.0'], encoding='utf-8',
                                                 errors='ignore', stderr=subprocess.DEVNULL,
                                                 creationflags=flags)
                match = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)",
                                  output, re.M)
            else:
                output = subprocess.check_output(['ip', '-4', 'route', 'show', 'default'],
                                                 encoding='utf-8', errors='ignore',
                                                 stderr=subprocess.DEVNULL)
                match = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", output)
            return match.group(1) if match else ""
        except Exception:
            return ""

    def _read_arp_table(self) -> Dict[str, str]:
        """The OS neighbour table as {ip: MAC}, resolved unicast entries only."""
        text = ""
        try:
            if self.os_type == 'Linux' and os.path.exists('/proc/net/arp'):
                # IP address  HW type  Flags  HW address  Mask  Device
                with open('/proc/net/arp', 'r') as f:
                    # Flags 0x0 marks an entry whose resolution never completed
                    text = "\n".join(line for line in f.read().split("\n")[1:]
                                     if len(line.split()) > 3 and line.split()[2] != '0x0')
            else:
                # -n keeps macOS/Linux arp from reverse-resolving every entry
                cmd = ['arp', '-a'] if self.os_type == 'Windows' else ['arp', '-an']
                text = subprocess.check_output(
                    cmd, encoding='utf-8', errors='ignore', stderr=subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW if self.os_type == 'Windows' else 0)
        except Exception as e:
            logger.error(f"Could not read ARP table: {e}")
            return {}
        return self._parse_arp_table(text)

    @classmethod
    def _parse_arp_table(cls, text: str) -> Dict[str, str]:
        table = {}
        for line in text.split("\n"):
            ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
            mac_match = re.search(r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:-])", line)
            if not ip_match or not mac_match:
                continue
            mac = cls._normalize_mac(mac_match.group(1))
            first_octet = int(mac[:2], 16)
            # Skip broadcast/multicast (group bit set) and unresolved entries
            if first_octet & 0x01 or mac == "00:00:00:00:00:00":
                continue
            table[ip_match.group(1)] = mac
        return table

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
        """Reverse DNS, bounded: the resolver can hang for half a minute
        when the LAN's DNS server is unreachable, and it has no timeout knob.
        """
        if self._rdns_unavailable:
            return ""
        result = []

        def resolve():
            try:
                result.append(socket.gethostbyaddr(ip)[0])
            except Exception:
                result.append("")

        worker = threading.Thread(target=resolve, daemon=True)
        worker.start()
        worker.join(2.0)
        if worker.is_alive():
            # One hang means the rest would hang too; skip them this scan.
            self._rdns_unavailable = True
            return ""
        return result[0] if result else ""
