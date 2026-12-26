"""Active LAN discovery protocols, standard library only.

Three probes, each of which returns a dict keyed by IPv4 address:

* mDNS / DNS-SD  -- friendly names, advertised services, TXT model records
* SSDP / UPnP    -- friendlyName, manufacturer, modelName, deviceType
* NetBIOS        -- Windows / Samba machine names and workgroups

None of them needs elevated privileges. Everything that arrives off the wire
is untrusted, so the parsers bound every read and never raise on bad input.
"""

import errno
import ipaddress
import logging
import platform
import re
import shutil
import socket
import struct
import subprocess
import time
import urllib.parse
import urllib.request
from typing import Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger("NetScan")

# --------------------------------------------------------------------------
# mDNS / DNS-SD
# --------------------------------------------------------------------------

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
META_QUERY = "_services._dns-sd._udp.local"

TYPE_A = 1
TYPE_PTR = 12
TYPE_TXT = 16
TYPE_SRV = 33

# Asked up front. The meta query above should enumerate every type on the
# link, but plenty of devices answer for their own type and not the meta one.
COMMON_SERVICES = [
    "_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp",
    "_apple-mobdev2._tcp", "_homekit._tcp", "_hap._tcp", "_hap._udp",
    "_googlecast._tcp", "_androidtvremote2._tcp", "_spotify-connect._tcp",
    "_sonos._tcp", "_amzn-wplay._tcp", "_roku._tcp", "_rsp._tcp",
    "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
    "_scanner._tcp", "_uscan._tcp",
    "_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp", "_nfs._tcp",
    "_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp",
    "_http._tcp", "_https._tcp", "_rtsp._tcp", "_axis-video._tcp",
    "_hue._tcp", "_matter._tcp", "_matterc._udp", "_meshcop._udp",
    "_esphomelib._tcp", "_miio._udp", "_shelly._tcp", "_home-assistant._tcp",
    "_mqtt._tcp", "_daap._tcp", "_nvstream._tcp", "_octoprint._tcp",
    "_ewelink._tcp",
]

# Instances of these services are named after the machine, so they are worth
# a follow-up _device-info query, which is where Apple publishes the model.
_DEVICE_INFO_HINTS = {
    "_smb._tcp", "_afpovertcp._tcp", "_ssh._tcp", "_sftp-ssh._tcp",
    "_rfb._tcp", "_airplay._tcp", "_companion-link._tcp", "_workstation._tcp",
}


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode("utf-8")[:63]
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_dns_query(questions: Iterable[Tuple[str, int]]) -> bytes:
    """Build a one-packet DNS query from (name, qtype) pairs."""
    questions = list(questions)
    packet = struct.pack("!6H", 0, 0, len(questions), 0, 0, 0)
    for name, qtype in questions:
        # Top bit of the class asks for a unicast reply (RFC 6762 5.4).
        packet += _encode_name(name) + struct.pack("!2H", qtype, 0x8001)
    return packet


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Decode a possibly compressed DNS name. Returns (name, next_offset)."""
    labels = []
    end = None
    jumps = 0
    while True:
        if offset >= len(data):
            raise ValueError("name runs past end of packet")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumps += 1
            if jumps > 32:  # pointer loop
                raise ValueError("compression loop")
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
        if len(labels) > 127:
            raise ValueError("name too long")
    return ".".join(labels), (end if end is not None else offset)


def parse_dns_records(data: bytes) -> List[Tuple[str, int, object]]:
    """Return [(name, rtype, value)] for the A/PTR/SRV/TXT records in a packet.

    value is: A -> dotted IP, PTR -> target name, SRV -> target host,
    TXT -> dict of key/value strings. Malformed packets yield what could be
    read before the damage.
    """
    records = []
    try:
        if len(data) < 12:
            return records
        _, _, qd, an, ns, ar = struct.unpack("!6H", data[:12])
        offset = 12
        for _ in range(qd):
            _, offset = _read_name(data, offset)
            offset += 4
        for _ in range(an + ns + ar):
            name, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _, _, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            rdata_end = offset + rdlen
            if rdata_end > len(data):
                break
            if rtype == TYPE_A and rdlen == 4:
                records.append((name, rtype, socket.inet_ntoa(data[offset:rdata_end])))
            elif rtype == TYPE_PTR:
                records.append((name, rtype, _read_name(data, offset)[0]))
            elif rtype == TYPE_SRV and rdlen > 6:
                records.append((name, rtype, _read_name(data, offset + 6)[0]))
            elif rtype == TYPE_TXT:
                txt = {}
                pos = offset
                while pos < rdata_end:
                    size = data[pos]
                    pos += 1
                    entry = data[pos:min(pos + size, rdata_end)].decode("utf-8", "replace")
                    pos += size
                    if "=" in entry:
                        key, value = entry.split("=", 1)
                        txt[key.lower()] = value
                records.append((name, rtype, txt))
            offset = rdata_end
    except (ValueError, struct.error, IndexError):
        pass
    return records


def _strip_local(name: str) -> str:
    return name[:-6] if name.lower().endswith(".local") else name


def _split_instance(full_name: str) -> Tuple[str, str]:
    """'Living Room._airplay._tcp.local' -> ('Living Room', '_airplay._tcp')."""
    match = re.match(r"^(.*)\.(_[^.]+\._(?:tcp|udp))\.local$", full_name, re.I)
    if not match:
        return "", ""
    return match.group(1), match.group(2).lower()


class MdnsResult:
    """Accumulates mDNS records and resolves them to per-IP evidence."""

    def __init__(self):
        self.instances = {}      # full instance name -> responder IP
        self.srv = {}            # full instance name -> target host
        self.txt = {}            # full instance name -> dict
        self.addresses = {}      # host name (lower) -> set of IPs
        self.reverse = {}        # IP -> host name, from in-addr.arpa answers
        self.service_types = set()

    def feed(self, data: bytes, source_ip: str):
        for name, rtype, value in parse_dns_records(data):
            lname = name.lower()
            if rtype == TYPE_PTR:
                if lname == META_QUERY:
                    stype = _strip_local(value).lower()
                    if re.match(r"^_[^.]+\._(tcp|udp)$", stype):
                        self.service_types.add(stype)
                elif lname.endswith(".in-addr.arpa"):
                    octets = lname[:-len(".in-addr.arpa")].split(".")
                    if len(octets) == 4:
                        self.reverse[".".join(reversed(octets))] = value
                elif _split_instance(value)[1]:
                    self.instances.setdefault(value, source_ip)
            elif rtype == TYPE_SRV:
                self.srv[name] = value
                self.instances.setdefault(name, source_ip)
            elif rtype == TYPE_TXT:
                if _split_instance(name)[1]:
                    self.txt.setdefault(name, {}).update(value)
                    self.instances.setdefault(name, source_ip)
            elif rtype == TYPE_A:
                self.addresses.setdefault(lname, set()).add(value)

    def by_ip(self) -> Dict[str, dict]:
        """{ip: {'names': [...], 'hostname': str, 'services': set, 'txt': dict}}"""
        hosts = {}

        def entry(ip):
            return hosts.setdefault(
                ip, {"names": [], "hostname": "", "services": set(), "txt": {}})

        for full_name, source_ip in self.instances.items():
            label, service = _split_instance(full_name)
            if not service:
                continue
            target = self.srv.get(full_name, "")
            ips = self.addresses.get(target.lower(), set())
            # Prefer the address the service resolves to: sleep proxies and
            # mDNS reflectors answer on behalf of other machines. Fall back
            # to whoever sent the packet when the record set is incomplete.
            ip = source_ip if (source_ip in ips or not ips) else sorted(ips)[0]
            if not ip:
                continue
            host = entry(ip)
            host["services"].add(service)
            if target and not host["hostname"]:
                host["hostname"] = target.rstrip(".")
            if service != "_device-info._tcp" and label and label not in host["names"]:
                host["names"].append((service, label))
            for key, value in self.txt.get(full_name, {}).items():
                host["txt"].setdefault(key, value)

        for ip, name in self.reverse.items():
            host = entry(ip)
            if not host["hostname"]:
                host["hostname"] = name.rstrip(".")
        return hosts


def _mdns_socket(local_ip: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    try:
        # Without this a multi-homed machine sends out its default route
        # interface, which may not be the subnet being scanned.
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                        socket.inet_aton(local_ip))
        sock.bind((local_ip, 0))
    except OSError:
        sock.bind(("", 0))
    return sock


# What sendto() raises when the OS refuses to let this process talk to the
# LAN at all. On macOS that is the Local Network privacy setting.
_BLOCKED_ERRNOS = (errno.EHOSTUNREACH, errno.EPERM, errno.EACCES, errno.ENETUNREACH)

BLOCKED_NOTE = ("Some devices and details are missing: macOS is blocking local network "
                "access for the app running NetScan. Allow it under System Settings > "
                "Privacy & Security > Local Network, then scan again.")


def _note_blocked(notes, exc: OSError):
    if notes is not None and exc.errno in _BLOCKED_ERRNOS and "blocked" not in notes:
        notes.append("blocked")


def _send_questions(sock, questions: List[Tuple[str, int]]) -> Optional[OSError]:
    """Multicast the questions. Returns the error if the send was refused."""
    # Keep packets small enough to stay clear of the MTU.
    for start in range(0, len(questions), 12):
        try:
            sock.sendto(build_dns_query(questions[start:start + 12]),
                        (MDNS_GROUP, MDNS_PORT))
        except OSError as exc:
            logger.debug("mDNS send failed: %s", exc)
            return exc
    return None


def scan_mdns(local_ip: str, duration: float = 4.0, stop_event=None,
              reverse_ips: Iterable[str] = (), notes: Optional[list] = None) -> Dict[str, dict]:
    """Browse DNS-SD on the local link. Blocks for about `duration` seconds.

    Queries leave from an ephemeral port, which makes them "legacy unicast"
    queries (RFC 6762 6.7): responders reply straight to us, so no multicast
    group membership or port 5353 bind is needed -- both of which fight with
    the OS's own mDNS daemon.

    reverse_ips are additionally looked up by address, which gets a
    `name.local` out of hosts that advertise no services.

    If the OS refuses the send, "blocked" is appended to `notes` and, on
    macOS, the browse is redone through the system's own mDNS daemon.
    """
    result = MdnsResult()
    try:
        sock = _mdns_socket(local_ip)
    except OSError as exc:
        logger.warning("mDNS unavailable: %s", exc)
        return {}

    asked_types = set()
    asked_info = set()

    def ask_new():
        questions = []
        for stype in set(COMMON_SERVICES) | result.service_types:
            if stype not in asked_types:
                asked_types.add(stype)
                questions.append((stype + ".local", TYPE_PTR))
        for full_name in list(result.instances):
            label, service = _split_instance(full_name)
            if service in _DEVICE_INFO_HINTS and label not in asked_info:
                asked_info.add(label)
                questions.append((label + "._device-info._tcp.local", TYPE_TXT))
        if questions:
            _send_questions(sock, questions)

    def ask_reverse():
        questions = []
        for ip in reverse_ips:
            arpa = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
            questions.append((arpa, TYPE_PTR))
        if questions:
            _send_questions(sock, questions)

    try:
        start = time.monotonic()
        refused = _send_questions(sock, [(META_QUERY, TYPE_PTR)])
        if refused is not None:
            _note_blocked(notes, refused)
            sock.close()
            return scan_mdns_dnssd(duration, stop_event)
        ask_new()
        ask_reverse()
        resent = False
        sock.settimeout(0.25)
        while time.monotonic() - start < duration:
            if stop_event is not None and stop_event.is_set():
                break
            # UDP is lossy and sleepy WiFi clients miss packets: ask twice.
            if not resent and time.monotonic() - start > 1.0:
                resent = True
                asked_types.clear()
                _send_questions(sock, [(META_QUERY, TYPE_PTR)])
                ask_reverse()
            ask_new()
            try:
                data, addr = sock.recvfrom(9000)
            except socket.timeout:
                continue
            except OSError:
                break
            result.feed(data, addr[0])
    finally:
        sock.close()
    return result.by_ip()


# --------------------------------------------------------------------------
# mDNS via the macOS `dns-sd` tool
# --------------------------------------------------------------------------
#
# macOS will not let a process send to the LAN until the user grants it Local
# Network access, and a script run from a terminal inherits whatever the
# terminal was granted -- often nothing. `dns-sd` asks the system mDNS daemon
# instead, which is always allowed, so it serves as the fallback. It is slower
# and coarser (one process per question), hence not the first choice.

_DNSSD_TIMESTAMP = r"^\s*\d+:\d+:\d+\.\d+\s+"


def _run_dnssd(commands: List[List[str]], wait: float, stop_event=None) -> List[str]:
    """Run dns-sd invocations side by side for `wait` seconds; return outputs.

    dns-sd never exits on its own, so each process is terminated once the
    time is up and whatever it printed until then is collected.
    """
    outputs = []
    for start in range(0, len(commands), 40):   # bound concurrent processes
        procs = []
        for cmd in commands[start:start + 40]:
            try:
                procs.append(subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    encoding="utf-8", errors="replace"))
            except OSError as exc:
                logger.debug("dns-sd failed to start: %s", exc)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if stop_event is not None and stop_event.is_set():
                break
            time.sleep(0.1)
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                outputs.append(proc.communicate(timeout=2)[0] or "")
            except Exception:
                proc.kill()
                outputs.append("")
    return outputs


def _dnssd_unescape(text: str) -> str:
    """Undo dns-sd's escaping: '\\032' is a decimal byte, '\\ ' a literal."""
    raw = bytearray()
    i = 0
    data = text.encode("utf-8")
    while i < len(data):
        if data[i:i + 1] == b"\\" and data[i + 1:i + 4].isdigit() and len(data[i + 1:i + 4]) == 3:
            raw.append(int(data[i + 1:i + 4]) & 0xFF)
            i += 4
        elif data[i:i + 1] == b"\\" and i + 1 < len(data):
            raw.append(data[i + 1])
            i += 2
        else:
            raw.append(data[i])
            i += 1
    return raw.decode("utf-8", "replace")


def parse_dnssd_browse(output: str) -> List[Tuple[str, str]]:
    """(service type column, instance name column) for each 'Add' row."""
    rows = []
    for line in output.split("\n"):
        # Timestamp  A/R  Flags  if  Domain  Service Type  Instance Name
        match = re.match(_DNSSD_TIMESTAMP + r"Add\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+(.*\S)\s*$", line)
        if match:
            rows.append((match.group(2), match.group(3)))
    return rows


def parse_dnssd_lookup(output: str) -> Tuple[str, Dict[str, str]]:
    """(target host, TXT dict) from `dns-sd -L` output."""
    target = ""
    txt = {}
    lines = output.split("\n")
    for index, line in enumerate(lines):
        match = re.search(r" can be reached at (\S+?)\.?:\d+ \(interface", line)
        if not match:
            continue
        target = match.group(1)
        if index + 1 < len(lines):
            # key=value pairs separated by unescaped spaces
            for pair in re.split(r"(?<!\\) ", lines[index + 1].strip()):
                if "=" in pair:
                    key, value = pair.split("=", 1)
                    txt[key.lower()] = _dnssd_unescape(value)
        break
    return target, txt


def parse_dnssd_address(output: str) -> List[str]:
    """IPv4 addresses from `dns-sd -G v4` output."""
    found = []
    for line in output.split("\n"):
        match = re.match(_DNSSD_TIMESTAMP + r"Add\s+\S+\s+\S+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s", line)
        if match and match.group(1) != "0.0.0.0":
            found.append(match.group(1))
    return found


def scan_mdns_dnssd(duration: float = 4.0, stop_event=None) -> Dict[str, dict]:
    """Browse DNS-SD through the macOS mDNS daemon. Same result as scan_mdns."""
    tool = shutil.which("dns-sd") if platform.system() == "Darwin" else None
    if not tool:
        return {}
    step = max(1.0, duration / 4.0)
    result = MdnsResult()

    # 1. Which service types exist on the link
    types = set()
    for output in _run_dnssd([[tool, "-B", _strip_local(META_QUERY), "local"]], step, stop_event):
        for domain, label in parse_dnssd_browse(output):      # '_tcp.local.', '_airplay'
            stype = "%s.%s" % (label, domain.split(".")[0])
            if re.match(r"^_[^.]+\._(tcp|udp)$", stype):
                types.add(stype.lower())
    types = sorted(types)

    # 2. Instances of each type
    instances = []
    outputs = _run_dnssd([[tool, "-B", stype, "local"] for stype in types], step, stop_event)
    for stype, output in zip(types, outputs):
        for _, label in parse_dnssd_browse(output):
            if (label, stype) not in instances:
                instances.append((label, stype))
    instances = instances[:200]

    # 3. Host and TXT record behind each instance
    outputs = _run_dnssd([[tool, "-L", label, stype, "local"] for label, stype in instances],
                         step, stop_event)
    targets = set()
    for (label, stype), output in zip(instances, outputs):
        target, txt = parse_dnssd_lookup(output)
        if not target:
            continue
        full_name = "%s.%s.local" % (label, stype)
        result.instances[full_name] = ""
        result.srv[full_name] = target
        result.txt[full_name] = txt
        targets.add(target)

    # 4. Address of each host
    targets = sorted(targets)
    outputs = _run_dnssd([[tool, "-G", "v4", target] for target in targets], step, stop_event)
    for target, output in zip(targets, outputs):
        for address in parse_dnssd_address(output):
            result.addresses.setdefault(target.lower(), set()).add(address)

    return result.by_ip()


# --------------------------------------------------------------------------
# SSDP / UPnP
# --------------------------------------------------------------------------

SSDP_GROUP = "239.255.255.250"
SSDP_PORT = 1900
_MAX_DESCRIPTION_BYTES = 256 * 1024


def parse_ssdp_response(data: bytes) -> Dict[str, str]:
    """HTTP-over-UDP headers as a lower-cased dict."""
    headers = {}
    for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers


def parse_upnp_description(xml_text: str) -> Dict[str, str]:
    """Pull the root device's identity out of a UPnP description document.

    Regex rather than an XML parser on purpose: this text comes from arbitrary
    devices on the network, and only five flat fields are wanted.
    """
    info = {}
    for key, tag in (("friendly_name", "friendlyName"),
                     ("manufacturer", "manufacturer"),
                     ("model_name", "modelName"),
                     ("model_number", "modelNumber"),
                     ("device_type", "deviceType")):
        match = re.search(r"<%s>\s*([^<]{1,200}?)\s*</%s>" % (tag, tag), xml_text, re.I)
        if match:
            value = match.group(1)
            for entity, char in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"),
                                 ("&quot;", '"'), ("&apos;", "'")):
                value = value.replace(entity, char)
            info[key] = value
    return info


def _fetch_description(location: str, responder_ip: str) -> Dict[str, str]:
    """Fetch a device description, but only from the device that sent it."""
    try:
        url = urllib.parse.urlsplit(location)
        # A LOCATION header is attacker-controlled; never let it point us at
        # some other host or scheme.
        if url.scheme != "http" or url.hostname != responder_ip:
            return {}
        # No proxies: the target is on the local link by construction.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(location, timeout=2) as response:
            body = response.read(_MAX_DESCRIPTION_BYTES)
        return parse_upnp_description(body.decode("utf-8", "replace"))
    except Exception as exc:
        logger.debug("UPnP description fetch failed for %s: %s", responder_ip, exc)
        return {}


def scan_ssdp(local_ip: str, duration: float = 3.0, stop_event=None,
              notes: Optional[list] = None) -> Dict[str, dict]:
    """M-SEARCH the link and fetch each responder's description document.

    Returns {ip: {'friendly_name', 'manufacturer', 'model_name',
    'model_number', 'device_type', 'server', 'st': set}} with keys present
    only when known.
    """
    request = ("M-SEARCH * HTTP/1.1\r\n"
               "HOST: 239.255.255.250:1900\r\n"
               'MAN: "ssdp:discover"\r\n'
               "MX: 2\r\n"
               "ST: ssdp:all\r\n\r\n").encode("ascii")
    hosts = {}
    locations = {}
    try:
        sock = _mdns_socket(local_ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    except OSError as exc:
        logger.warning("SSDP unavailable: %s", exc)
        return {}

    try:
        start = time.monotonic()
        sends = 0
        sock.settimeout(0.25)
        while time.monotonic() - start < duration:
            if stop_event is not None and stop_event.is_set():
                break
            if sends < 2 and time.monotonic() - start >= sends * 0.5:
                sends += 1
                try:
                    sock.sendto(request, (SSDP_GROUP, SSDP_PORT))
                except OSError as exc:
                    logger.debug("SSDP send failed: %s", exc)
                    _note_blocked(notes, exc)
                    break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            headers = parse_ssdp_response(data)
            ip = addr[0]
            host = hosts.setdefault(ip, {"st": set()})
            if headers.get("server"):
                host["server"] = headers["server"]
            if headers.get("st"):
                host["st"].add(headers["st"])
            location = headers.get("location")
            if location:
                # The root device's document describes the box as a whole;
                # embedded services often point at narrower ones.
                if ip not in locations or "rootdevice" in headers.get("st", ""):
                    locations[ip] = location
    finally:
        sock.close()

    for ip, location in locations.items():
        if stop_event is not None and stop_event.is_set():
            break
        hosts[ip].update(_fetch_description(location, ip))
    return hosts


# --------------------------------------------------------------------------
# NetBIOS node status
# --------------------------------------------------------------------------

NETBIOS_PORT = 137
# Header (1 question) + wildcard name "*" in first-level encoding + NBSTAT/IN
_NBSTAT_QUERY = (struct.pack("!6H", 0x4E53, 0, 1, 0, 0, 0)
                 + b"\x20CK" + b"A" * 30 + b"\x00"
                 + struct.pack("!2H", 0x0021, 0x0001))


def parse_nbstat_response(data: bytes) -> Dict[str, str]:
    """{'name': machine name, 'group': workgroup/domain} from a node status reply."""
    info = {}
    try:
        if len(data) < 57 or not data[2] & 0x80:
            return info
        offset = 12
        # Echoed name: normally 34 bytes of encoded labels, occasionally a pointer
        while offset < len(data) and data[offset] != 0:
            if data[offset] & 0xC0 == 0xC0:
                offset += 1
                break
            offset += data[offset] + 1
        offset += 1 + 10  # terminator, then type/class/ttl/rdlength
        count = data[offset]
        offset += 1
        for _ in range(count):
            entry = data[offset:offset + 18]
            if len(entry) < 18:
                break
            offset += 18
            name = entry[:15].decode("ascii", "replace").strip(" \x00")
            suffix = entry[15]
            is_group = bool(entry[16] & 0x80)
            if suffix != 0x00 or not name or name.startswith("IS~"):
                continue
            info.setdefault("group" if is_group else "name", name)
    except IndexError:
        pass
    return info


def scan_netbios(ips: Iterable[str], local_ip: str = "", duration: float = 1.5,
                 stop_event=None) -> Dict[str, dict]:
    """Send a node status request to each IP and collect the answers."""
    ips = list(ips)
    hosts = {}
    if not ips:
        return hosts
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((local_ip, 0))
        except OSError:
            sock.bind(("", 0))
    except OSError as exc:
        logger.warning("NetBIOS unavailable: %s", exc)
        return hosts

    try:
        for ip in ips:
            try:
                sock.sendto(_NBSTAT_QUERY, (ip, NETBIOS_PORT))
            except OSError:
                continue
        wanted = set(ips)
        start = time.monotonic()
        sock.settimeout(0.25)
        while time.monotonic() - start < duration:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] in wanted:
                info = parse_nbstat_response(data)
                if info:
                    hosts[addr[0]] = info
    finally:
        sock.close()
    return hosts


def in_network(ip: str, network: ipaddress.IPv4Network) -> bool:
    try:
        return ipaddress.IPv4Address(ip) in network
    except ValueError:
        return False
