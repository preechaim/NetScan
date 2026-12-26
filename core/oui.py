"""Offline MAC vendor lookup from a bundled copy of the IEEE OUI registry.

The data file is `core/data/oui.tsv`: one `PREFIX<TAB>Vendor` line per
assignment, PREFIX being 6, 7 or 9 upper-case hex digits (24-, 28- and 36-bit
blocks). Regenerate it with `python tools/update_oui.py`.
"""

import logging
import os
import threading
from typing import Dict, Optional

logger = logging.getLogger("NetScan")

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "oui.tsv")

PRIVATE_ADDRESS = "Private address (randomized)"

_table = None  # type: Optional[Dict[str, str]]
_lock = threading.Lock()


def _load() -> Dict[str, str]:
    global _table
    with _lock:
        if _table is None:
            table = {}
            try:
                with open(DATA_FILE, "r", encoding="utf-8") as handle:
                    for line in handle:
                        prefix, _, vendor = line.rstrip("\n").partition("\t")
                        if prefix and vendor and not prefix.startswith("#"):
                            table[prefix] = vendor
            except OSError as exc:
                logger.warning("Offline vendor database unavailable: %s", exc)
            _table = table
        return _table


def _hex(mac: str) -> str:
    digits = "".join(c for c in (mac or "").upper() if c in "0123456789ABCDEF")
    return digits if len(digits) == 12 else ""


def is_randomized(mac: str) -> bool:
    """True for locally administered addresses.

    Phones and laptops present one of these per network by default
    ("Private Wi-Fi Address" on Apple devices), so the prefix names no
    manufacturer and looking it up is pointless.
    """
    digits = _hex(mac)
    return bool(digits) and bool(int(digits[:2], 16) & 0x02)


def lookup(mac: str) -> str:
    """Vendor name for a MAC, or '' when the registry has no entry."""
    digits = _hex(mac)
    if not digits:
        return ""
    table = _load()
    # Longest prefix first: small blocks are carved out of larger ones.
    for length in (9, 7, 6):
        vendor = table.get(digits[:length])
        if vendor:
            return vendor
    return ""


def size() -> int:
    return len(_load())
