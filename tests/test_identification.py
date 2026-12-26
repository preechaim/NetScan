"""Run with:  python -m unittest discover -s tests -t ."""

import socket
import struct
import unittest

from core import discovery, oui
from core.identify import identify, short_vendor
from core.network_scanner import NetworkScanner


def _name(name):
    return discovery._encode_name(name)


def _record(name, rtype, rdata):
    return _name(name) + struct.pack("!HHIH", rtype, 0x8001, 120, len(rdata)) + rdata


def _response(records):
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def _txt(pairs):
    out = b""
    for key, value in pairs.items():
        entry = ("%s=%s" % (key, value)).encode()
        out += bytes([len(entry)]) + entry
    return out


class DnsParsing(unittest.TestCase):
    def test_query_round_trip(self):
        packet = discovery.build_dns_query([("_ipp._tcp.local", discovery.TYPE_PTR)])
        self.assertEqual(struct.unpack("!6H", packet[:12])[2], 1)
        self.assertEqual(discovery._read_name(packet, 12)[0], "_ipp._tcp.local")

    def test_compressed_names(self):
        # PTR whose rdata is "Den" + pointer back to the owner name at offset 12
        owner = _name("_airplay._tcp.local")
        rdata = b"\x03Den\xc0\x0c"
        packet = (struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + owner
                  + struct.pack("!HHIH", discovery.TYPE_PTR, 1, 120, len(rdata)) + rdata)
        self.assertEqual(discovery.parse_dns_records(packet),
                         [("_airplay._tcp.local", discovery.TYPE_PTR, "Den._airplay._tcp.local")])

    def test_hostile_packets_do_not_raise(self):
        loop = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c"
        for packet in (b"", b"\x00" * 5, loop, b"\xff" * 300,
                       struct.pack("!6H", 0, 0, 0, 65535, 0, 0)):
            self.assertEqual(discovery.parse_dns_records(packet), [])

    def test_service_resolves_to_advertised_address(self):
        instance = "Living Room._airplay._tcp.local"
        packet = _response([
            _record("_services._dns-sd._udp.local", discovery.TYPE_PTR, _name("_airplay._tcp.local")),
            _record("_airplay._tcp.local", discovery.TYPE_PTR, _name(instance)),
            _record(instance, discovery.TYPE_SRV, struct.pack("!3H", 0, 0, 7000) + _name("Living-Room.local")),
            _record(instance, discovery.TYPE_TXT, _txt({"model": "AppleTV6,2"})),
            _record("Living-Room.local", discovery.TYPE_A, socket.inet_aton("192.168.1.20")),
        ])
        result = discovery.MdnsResult()
        # Sent by a proxy at .99 on behalf of the device at .20
        result.feed(packet, "192.168.1.99")
        self.assertIn("_airplay._tcp", result.service_types)
        hosts = result.by_ip()
        self.assertEqual(list(hosts), ["192.168.1.20"])
        host = hosts["192.168.1.20"]
        self.assertEqual(host["names"], [("_airplay._tcp", "Living Room")])
        self.assertEqual(host["hostname"], "Living-Room.local")
        self.assertEqual(host["txt"]["model"], "AppleTV6,2")

    def test_falls_back_to_sender_without_address_record(self):
        result = discovery.MdnsResult()
        result.feed(_response([_record("_ipp._tcp.local", discovery.TYPE_PTR,
                                       _name("EPSON ET-2850._ipp._tcp.local"))]), "192.168.1.30")
        self.assertEqual(result.by_ip()["192.168.1.30"]["services"], {"_ipp._tcp"})

    def test_reverse_lookup(self):
        result = discovery.MdnsResult()
        result.feed(_response([_record("7.1.168.192.in-addr.arpa", discovery.TYPE_PTR,
                                       _name("Mias-iPad.local"))]), "192.168.1.7")
        self.assertEqual(result.by_ip()["192.168.1.7"]["hostname"], "Mias-iPad.local")


class DnsSdTool(unittest.TestCase):
    def test_browse(self):
        output = ("Browsing for _services._dns-sd._udp.local\n"
                  "DATE: ---Sat 26 Dec 2026---\n"
                  " 1:49:02.978  ...STARTING...\n"
                  "Timestamp     A/R    Flags  if Domain               Service Type         Instance Name\n"
                  " 1:49:02.979  Add        3   4 .                    _udp.local.          _asquic\n"
                  " 1:49:03.243  Add        2   5 local.               _airplay._tcp.       Living Room TV\n"
                  " 1:49:04.000  Rmv        0   5 local.               _airplay._tcp.       Gone\n")
        self.assertEqual(discovery.parse_dnssd_browse(output),
                         [("_udp.local.", "_asquic"), ("_airplay._tcp.", "Living Room TV")])

    def test_lookup(self):
        output = (" 1:49:45.964  Den._airplay._tcp.local. can be reached at Den-TV.local.:7000 (interface 5)\n"
                  " model=AppleTV6,2 fn=Den\\ TV flags=0x4\n")
        self.assertEqual(discovery.parse_dnssd_lookup(output),
                         ("Den-TV.local", {"model": "AppleTV6,2", "fn": "Den TV", "flags": "0x4"}))
        self.assertEqual(discovery.parse_dnssd_lookup("Lookup x\n"), ("", {}))

    def test_address(self):
        output = ("Timestamp     A/R  Flags         IF  Hostname          Address          TTL\n"
                  " 1:49:47.986  Add  40000002       5  Den-TV.local.     192.168.1.20     120\n")
        self.assertEqual(discovery.parse_dnssd_address(output), ["192.168.1.20"])

    def test_unescape(self):
        self.assertEqual(discovery._dnssd_unescape("Living\\032Room\\ A caf\\195\\169"), "Living Room A café")

    def test_unresolved_instances_are_dropped(self):
        result = discovery.MdnsResult()
        result.instances["X._ipp._tcp.local"] = ""
        self.assertEqual(result.by_ip(), {})


class Ssdp(unittest.TestCase):
    def test_headers(self):
        headers = discovery.parse_ssdp_response(
            b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/root.xml\r\n"
            b"Server: Linux UPnP/1.0\r\nST: upnp:rootdevice\r\n\r\n")
        self.assertEqual(headers["location"], "http://192.168.1.1:5000/root.xml")
        self.assertEqual(headers["st"], "upnp:rootdevice")

    def test_description(self):
        info = discovery.parse_upnp_description(
            "<root><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>"
            "<friendlyName>Den TV &amp; Soundbar</friendlyName><manufacturer>TCL</manufacturer>"
            "<modelName>65C735</modelName></device></root>")
        self.assertEqual(info["friendly_name"], "Den TV & Soundbar")
        self.assertEqual(info["model_name"], "65C735")
        self.assertIn("MediaRenderer", info["device_type"])

    def test_location_must_be_the_responder(self):
        # Would hang or connect out if the guard were missing
        self.assertEqual(discovery._fetch_description("http://example.com/x.xml", "192.168.1.1"), {})
        self.assertEqual(discovery._fetch_description("file:///etc/passwd", "192.168.1.1"), {})


class Netbios(unittest.TestCase):
    def test_node_status(self):
        def entry(name, suffix, group):
            return name.ljust(15).encode() + bytes([suffix]) + struct.pack("!H", 0x8400 if group else 0x0400)
        names = entry("DESKTOP-AB12", 0x00, False) + entry("WORKGROUP", 0x00, True) + entry("DESKTOP-AB12", 0x20, False)
        packet = (struct.pack("!6H", 0x4E53, 0x8400, 0, 1, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00"
                  + struct.pack("!HHIH", 0x21, 1, 0, 1 + len(names) + 6) + bytes([3]) + names + b"\x00" * 6)
        self.assertEqual(discovery.parse_nbstat_response(packet),
                         {"name": "DESKTOP-AB12", "group": "WORKGROUP"})

    def test_garbage(self):
        self.assertEqual(discovery.parse_nbstat_response(b"\x00" * 80), {})
        self.assertEqual(discovery.parse_nbstat_response(b""), {})


class Oui(unittest.TestCase):
    def test_bundled_registry(self):
        self.assertGreater(oui.size(), 30000)
        self.assertEqual(oui.lookup("50:57:9C:87:0B:77"), "Seiko Epson Corporation")
        self.assertEqual(oui.lookup("50-57-9c-87-0b-77"), "Seiko Epson Corporation")
        self.assertEqual(oui.lookup("Unknown"), "")

    def test_randomized(self):
        for mac in ("52:B6:53:AB:2E:3D", "BE:07:46:1A:4F:BC", "EE:2A:63:C1:84:4D", "36:BD:E8:63:CE:08"):
            self.assertTrue(oui.is_randomized(mac), mac)
        self.assertFalse(oui.is_randomized("50:57:9C:87:0B:77"))
        self.assertFalse(oui.is_randomized("Unknown"))


class ArpTable(unittest.TestCase):
    def test_macos(self):
        table = NetworkScanner._parse_arp_table(
            "? (192.168.1.1) at e8:1:8d:2d:ec:45 on en0 ifscope [ethernet]\n"
            "? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]\n"
            "? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
            "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n")
        self.assertEqual(table, {"192.168.1.1": "E8:01:8D:2D:EC:45"})

    def test_windows(self):
        table = NetworkScanner._parse_arp_table(
            "Interface: 192.168.1.5 --- 0x4\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           00-11-22-33-44-55     dynamic\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n")
        self.assertEqual(table, {"192.168.1.1": "00:11:22:33:44:55"})

    def test_linux_proc(self):
        table = NetworkScanner._parse_arp_table(
            "192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        eth0\n")
        self.assertEqual(table, {"192.168.1.1": "00:11:22:33:44:55"})


class Identify(unittest.TestCase):
    def _host(self, **extra):
        host = {"ip": "192.168.1.50", "mac": "Unknown", "hostname": "", "vendor": ""}
        host.update(extra)
        return identify(host)

    def test_apple_tv(self):
        host = self._host(vendor="Apple, Inc.", mdns={
            "names": [("_airplay._tcp", "Living Room"), ("_raop._tcp", "AABBCCDDEEFF@Living Room")],
            "hostname": "Living-Room.local", "services": {"_airplay._tcp", "_raop._tcp"},
            "txt": {"model": "AppleTV6,2"}})
        self.assertEqual((host["name"], host["type"], host["model"]),
                         ("Living Room", "TV / streaming box", "AppleTV6,2"))
        self.assertEqual(host["hostname"], "Living-Room.local")

    def test_printer(self):
        host = self._host(vendor="Seiko Epson Corporation", mdns={
            "names": [("_http._tcp", "EPSON ET-2850 Series"), ("_ipp._tcp", "EPSON ET-2850 Series")],
            "hostname": "EPSON123.local", "services": {"_ipp._tcp", "_http._tcp"},
            "txt": {"ty": "EPSON ET-2850 Series", "usb_mfg": "EPSON"}})
        self.assertEqual(host["type"], "Printer")
        self.assertEqual(host["model"], "EPSON ET-2850 Series")

    def test_chromecast_uses_txt_name(self):
        host = self._host(mdns={"names": [("_googlecast._tcp", "Chromecast-Ultra-9f3a")],
                                "hostname": "", "services": {"_googlecast._tcp"},
                                "txt": {"fn": "Bedroom TV", "md": "Chromecast Ultra"}})
        self.assertEqual((host["name"], host["type"]), ("Bedroom TV", "TV / streaming box"))

    def test_upnp_tv(self):
        host = self._host(vendor="TCL King Electrical Appliances (Huizhou) Co., Ltd", upnp={
            "friendly_name": "Den TV", "manufacturer": "TCL", "model_name": "65C735",
            "device_type": "urn:schemas-upnp-org:device:MediaRenderer:1"})
        self.assertEqual((host["name"], host["type"], host["model"]),
                         ("Den TV", "TV / streaming box", "TCL 65C735"))

    def test_windows_pc(self):
        host = self._host(netbios={"name": "DESKTOP-AB12", "group": "WORKGROUP"})
        self.assertEqual((host["name"], host["type"], host["hostname"]),
                         ("DESKTOP-AB12", "Computer", "DESKTOP-AB12"))

    def test_gateway(self):
        host = self._host(vendor="Fiberhome Telecommunication Technologies Co.,LTD", is_gateway=True)
        self.assertEqual((host["name"], host["type"]), ("Fiberhome router", "Router"))

    def test_vendor_only(self):
        host = self._host(vendor="Tuya Smart Inc.")
        self.assertEqual((host["name"], host["type"]), ("Tuya Smart smart home device", "Smart home device"))

    def test_randomized(self):
        host = self._host(vendor=oui.PRIVATE_ADDRESS, randomized=True)
        self.assertEqual((host["name"], host["type"]), ("", "Phone / tablet / laptop"))

    def test_self(self):
        self.assertEqual(self._host(is_self=True, hostname="mbp.local")["name"], "mbp (this device)")
        self.assertEqual(self._host(is_self=True)["name"], "This device")
        self.assertEqual(self._host(is_self=True, randomized=True)["type"], "Computer")

    def test_nothing_known(self):
        host = self._host()
        self.assertEqual((host["name"], host["type"], host["model"]), ("", "", ""))

    def test_short_vendor(self):
        self.assertEqual(short_vendor("Seiko Epson Corporation"), "Seiko Epson")
        self.assertEqual(short_vendor("Apple, Inc."), "Apple")
        self.assertEqual(short_vendor("Unknown Vendor"), "")
        self.assertEqual(short_vendor("Beijing Xiaomi Mobile Software Co., Ltd"), "Xiaomi")


if __name__ == "__main__":
    unittest.main()
