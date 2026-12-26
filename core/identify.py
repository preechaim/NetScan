"""Turn the evidence gathered about a host into a name, a type and a model.

`identify(host)` reads these optional keys and fills in 'name', 'type' and
'model' (and 'hostname' when only a discovery protocol knew it):

    vendor, hostname, randomized, is_gateway, is_self
    mdns     {'names': [(service, label)], 'hostname', 'services', 'txt'}
    upnp     {'friendly_name', 'manufacturer', 'model_name', 'model_number',
              'device_type', 'server'}
    netbios  {'name', 'group'}

Rules are ordered from most to least specific; the first that matches wins.
"""

import re
from typing import Dict, Iterable, List, Tuple

# (Apple model identifier prefix, type)
_APPLE_MODELS = [
    ("MacBook", "Laptop"),
    ("iMac", "Desktop computer"),
    ("Macmini", "Desktop computer"),
    ("MacPro", "Desktop computer"),
    ("MacStudio", "Desktop computer"),
    ("Mac", "Computer"),
    ("AppleTV", "TV / streaming box"),
    ("AudioAccessory", "Smart speaker"),
    ("iPhone", "Phone"),
    ("iPad", "Tablet"),
    ("iPod", "Media player"),
    ("Watch", "Watch"),
    ("AirPort", "Router"),
    ("TimeCapsule", "Router"),
]

# (mDNS service type, type). Order matters: a printer also runs _http.
_SERVICE_TYPES = [
    ("_ipp._tcp", "Printer"),
    ("_ipps._tcp", "Printer"),
    ("_printer._tcp", "Printer"),
    ("_pdl-datastream._tcp", "Printer"),
    ("_uscan._tcp", "Printer / scanner"),
    ("_scanner._tcp", "Printer / scanner"),
    ("_octoprint._tcp", "3D printer"),
    ("_androidtvremote2._tcp", "TV / streaming box"),
    ("_roku._tcp", "TV / streaming box"),
    ("_rsp._tcp", "TV / streaming box"),
    ("_amzn-wplay._tcp", "TV / streaming box"),
    ("_googlecast._tcp", "Cast device"),
    ("_sonos._tcp", "Speaker"),
    ("_hue._tcp", "Smart home hub"),
    ("_home-assistant._tcp", "Smart home hub"),
    ("_axis-video._tcp", "Camera"),
    ("_nvstream._tcp", "Gaming PC"),
    ("_apple-mobdev2._tcp", "Phone / tablet"),
    ("_adisk._tcp", "NAS"),
    ("_hap._tcp", "Smart home device"),
    ("_hap._udp", "Smart home device"),
    ("_homekit._tcp", "Smart home device"),
    ("_matter._tcp", "Smart home device"),
    ("_matterc._udp", "Smart home device"),
    ("_esphomelib._tcp", "Smart home device"),
    ("_miio._udp", "Smart home device"),
    ("_shelly._tcp", "Smart home device"),
    ("_ewelink._tcp", "Smart home device"),
    ("_workstation._tcp", "Computer"),
    ("_rfb._tcp", "Computer"),
    ("_ssh._tcp", "Computer"),
    ("_sftp-ssh._tcp", "Computer"),
    ("_smb._tcp", "Computer / NAS"),
    ("_afpovertcp._tcp", "Computer / NAS"),
    ("_nfs._tcp", "Computer / NAS"),
    ("_airplay._tcp", "AirPlay device"),
    ("_raop._tcp", "AirPlay device"),
    ("_spotify-connect._tcp", "Speaker"),
    ("_rtsp._tcp", "Camera"),
    ("_companion-link._tcp", "Apple device"),
]

# (substring of the UPnP deviceType URN, type)
_UPNP_TYPES = [
    ("internetgatewaydevice", "Router"),
    ("wandevice", "Router"),
    ("wfadevice", "Router / access point"),
    ("wlanaccesspoint", "Router / access point"),
    ("zoneplayer", "Speaker"),
    ("printer", "Printer"),
    ("scanner", "Printer / scanner"),
    ("digitalsecuritycamera", "Camera"),
    ("tvdevice", "TV / streaming box"),
    ("dial", "TV / streaming box"),
    ("mediarenderer", "TV / media player"),
    ("mediaserver", "Media server / NAS"),
    ("lightingcontrols", "Smart home device"),
    ("binarylight", "Smart home device"),
    ("dimmablelight", "Smart home device"),
    ("hvac", "Smart home device"),
]

# (regex over model / friendly name / SSDP server string, type)
_TEXT_HINTS = [
    (r"\b(xbox|playstation|ps[345]|nintendo)\b", "Game console"),
    (r"\b(roku|fire ?tv|chromecast|shield|bravia|webos|tizen|smart ?tv|tv)\b",
     "TV / streaming box"),
    (r"\b(nest (mini|hub|audio)|google home|echo (dot|show|pop|studio)|homepod|sonos)\b", "Smart speaker"),
    (r"\b(laserjet|officejet|deskjet|pixma|ecotank|workforce|printer)\b", "Printer"),
    (r"\b(diskstation|synology|qnap|readynas|my ?cloud|nas)\b", "NAS"),
    (r"\b(camera|ipcam|doorbell)\b", "Camera"),
    (r"\b(router|gateway|access point|mesh|ont)\b", "Router"),
]

# (regex over the MAC vendor name, type). Only vendors whose products fall
# overwhelmingly into one category: Samsung, LG, Sony, HP, Microsoft and the
# like make too many kinds of thing for the name alone to say which.
_VENDOR_TYPES = [
    (r"espressif|tuya|shelly|itead|sonoff|shenzhen bilian|hi-flying|"
     r"signify|philips lighting|lifx|yeelight|meross|wemo|belkin|switchbot|"
     r"nest labs|ecobee|irobot|roborock|dyson|govee|aqara|lumi united",
     "Smart home device"),
    (r"hikvision|dahua|reolink|axis communications|wyze|arlo|amcrest|foscam|"
     r"ezviz|ring llc|eufy", "Camera"),
    (r"sonos|bose|harman|bang & olufsen|denon|d&m holdings|yamaha", "Speaker / audio"),
    (r"roku|tcl king|hisense|vizio|skyworth|vestel|tpv |funai", "TV / streaming box"),
    (r"nintendo|sony interactive|valve", "Game console"),
    (r"seiko epson|canon|brother industries|lexmark|xerox|kyocera|ricoh|"
     r"zebra technologies|konica", "Printer"),
    (r"synology|qnap|western digital|seagate|buffalo|drobo", "NAS"),
    (r"raspberry pi", "Raspberry Pi"),
    (r"tp-link|netgear|ubiquiti|mikrotik|cisco|aruba|ruckus|d-link|zyxel|"
     r"linksys|eero|juniper|fortinet|huawei tech|zte|fiberhome|arris|"
     r"technicolor|sagemcom|arcadyan|askey|tenda|mercusys|cambium|"
     r"extreme networks|netgate|draytek|keenetic|avm ", "Network device"),
    (r"xiaomi|oneplus|oppo|vivo mobile|realme|motorola mobility|hmd global|"
     r"fairphone|nothing technology", "Phone"),
    (r"amazon technologies", "Amazon device"),
    (r"^google", "Google device"),
    (r"^apple", "Apple device"),
    (r"intel corporate|dell|lenovo|hewlett packard|^hp inc|asustek|micro-star|"
     r"gigabyte|acer|framework computer|azurewave|liteon|rivet networks|"
     r"killer|realtek|vmware|parallels|pcs systemtechnik", "Computer"),
]

# Instance names of these services are what the owner called the device, in
# decreasing order of how reliably that is the case.
_NAME_SERVICES = [
    "_companion-link._tcp", "_airplay._tcp", "_raop._tcp", "_sonos._tcp",
    "_hap._tcp", "_homekit._tcp", "_ipp._tcp", "_ipps._tcp", "_printer._tcp",
    "_smb._tcp", "_afpovertcp._tcp", "_rfb._tcp", "_ssh._tcp", "_sftp-ssh._tcp",
    "_workstation._tcp", "_spotify-connect._tcp", "_hue._tcp",
]

# Legal-entity noise to drop when a vendor name stands in for a device name.
_VENDOR_SUFFIXES = re.compile(
    r"[,.]?\s+\b(co|corp|corporation|inc|incorporated|ltd|limited|llc|gmbh|ag|"
    r"sa|bv|b\.v|plc|company|technologies|technology|electronics|international|"
    r"communications?|telecommunications?|mobile software|"
    r"\(.*\))\b\.?.*$", re.I)


def short_vendor(vendor: str) -> str:
    """'Seiko Epson Corporation' -> 'Seiko Epson'."""
    if not vendor or vendor.startswith(("Unknown", "Resolving", "Private",
                                        "Lookup", "Error")):
        return ""
    short = _VENDOR_SUFFIXES.sub("", vendor).strip(" ,.")
    # "Beijing Xiaomi" -> "Xiaomi": the registry prefixes many names with a city
    short = re.sub(r"^(beijing|shenzhen|shanghai|hangzhou|guangzhou|guangdong|"
                   r"zhejiang|nanjing|chongqing|hui zhou|huizhou|dongguan|sichuan|"
                   r"qingdao|xiamen|wuhan|suzhou|chengdu|tianjin|fujian|jiangsu)\s+(?=\S)",
                   "", short, flags=re.I)
    return short or vendor


def _clean_label(service: str, label: str) -> str:
    # mDNS escapes dots and spaces in instance labels: "Living\ Room"
    label = re.sub(r"\\(\d{3})", lambda m: chr(int(m.group(1))), label)
    label = label.replace("\\", "")
    if service == "_raop._tcp" and "@" in label:
        label = label.split("@", 1)[1]          # "A1B2C3D4E5F6@Kitchen"
    if service == "_workstation._tcp":
        label = re.sub(r"\s*\[[0-9a-f:]{17}\]$", "", label, flags=re.I)
    return label.strip()


def _strip_domain(hostname: str) -> str:
    if not hostname or re.match(r"^\d+\.\d+\.\d+\.\d+$", hostname):
        return ""
    return hostname.rstrip(".").split(".")[0]


def _mdns_name(mdns: dict) -> str:
    txt = mdns.get("txt", {})
    # Cast devices use an opaque instance label and keep the real name in TXT
    if txt.get("fn"):
        return txt["fn"]
    names = [(s, _clean_label(s, l)) for s, l in mdns.get("names", [])]
    # Some services label their instances with a bare UUID; that names nothing
    names = [(s, l) for s, l in names
             if not re.match(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", l, re.I)]
    for wanted in _NAME_SERVICES:
        for service, label in names:
            if service == wanted and label:
                return label
    if txt.get("n"):
        return txt["n"]
    for service, label in names:
        # _http and friends tend to be "Web Interface" rather than a device name
        if label and service not in ("_http._tcp", "_https._tcp"):
            return label
    return ""


def _model(host: dict) -> str:
    mdns = host.get("mdns") or {}
    upnp = host.get("upnp") or {}
    txt = mdns.get("txt", {})

    parts = []
    if upnp.get("model_name"):
        maker = upnp.get("manufacturer", "")
        name = upnp["model_name"]
        if maker and maker.lower() not in name.lower():
            parts.append(maker)
        parts.append(name)
        number = upnp.get("model_number", "")
        if number and number.lower() not in name.lower() and len(number) < 30:
            parts.append(number)
        return " ".join(parts)

    for key in ("md", "ty", "model", "am", "usb_mdl", "product"):
        value = txt.get(key, "").strip("() ")
        if value:
            maker = txt.get("usb_mfg") or txt.get("manufacturer") or txt.get("mf") or ""
            if maker and maker.lower() not in value.lower():
                return "%s %s" % (maker, value)
            return value
    if "_ewelink._tcp" in mdns.get("services", ()) and txt.get("type"):
        return "eWeLink %s" % txt["type"]
    return ""


def _first_match(rules: Iterable[Tuple[str, str]], text: str) -> str:
    for pattern, device_type in rules:
        if re.search(pattern, text, re.I):
            return device_type
    return ""


def _type(host: dict, model: str) -> str:
    mdns = host.get("mdns") or {}
    upnp = host.get("upnp") or {}
    services = mdns.get("services", set())
    txt = mdns.get("txt", {})

    if host.get("is_gateway"):
        return "Router"

    # 1. Apple publishes an exact model identifier
    for key in ("model", "am", "md"):
        for prefix, device_type in _APPLE_MODELS:
            if txt.get(key, "").startswith(prefix):
                return device_type

    # 2. What the device says about itself, in words
    described = " ".join(filter(None, [
        model, upnp.get("friendly_name", ""), upnp.get("server", ""),
        txt.get("fn", ""),
    ]))
    hinted = _first_match(_TEXT_HINTS, described)

    # 3. Advertised services
    by_service = ""
    for service, device_type in _SERVICE_TYPES:
        if service in services:
            by_service = device_type
            break

    # 4. UPnP device class
    by_upnp = ""
    urn = upnp.get("device_type", "").lower()
    for needle, device_type in _UPNP_TYPES:
        if needle in urn:
            by_upnp = device_type
            break

    # Specific service classes beat words; words beat the catch-all classes
    # ("AirPlay device" / "MediaRenderer" describe a TV as well as a speaker).
    vague = {"AirPlay device", "Apple device", "Cast device", "Computer / NAS",
             "TV / media player", "Media server / NAS", "Speaker", "Computer"}
    for candidate in (by_service, by_upnp):
        if candidate and candidate not in vague:
            return candidate
    if hinted:
        return hinted
    if by_service or by_upnp:
        return by_service or by_upnp

    if (host.get("netbios") or {}).get("name"):
        return "Computer"

    by_vendor = _first_match(_VENDOR_TYPES, host.get("vendor", ""))
    if by_vendor:
        return by_vendor
    if host.get("is_self"):
        return "Computer"
    if host.get("randomized"):
        return "Phone / tablet / laptop"
    return ""


def identify(host: dict) -> dict:
    """Fill in host['name'], host['type'], host['model']. Returns host."""
    mdns = host.get("mdns") or {}
    upnp = host.get("upnp") or {}
    netbios = host.get("netbios") or {}

    model = _model(host)
    device_type = _type(host, model)

    if not host.get("hostname"):
        host["hostname"] = mdns.get("hostname") or netbios.get("name", "")

    name = (_mdns_name(mdns)
            or upnp.get("friendly_name", "")
            or netbios.get("name", "")
            or _strip_domain(host.get("hostname", ""))
            or _strip_domain(mdns.get("hostname", "")))
    if not name:
        # Nothing named it: describe it instead, e.g. "Seiko Epson printer"
        vendor = short_vendor(host.get("vendor", ""))
        if vendor and device_type and not device_type.lower().startswith(vendor.lower()):
            name = "%s %s" % (vendor, device_type[0].lower() + device_type[1:])
        else:
            name = vendor or ("Router" if host.get("is_gateway") else "")
    if host.get("is_self"):
        name = ("%s (this device)" % name) if name else "This device"

    host["name"] = name
    host["type"] = device_type
    host["model"] = model
    return host
