import logging
import threading
import queue
import time
import urllib.request
import json
import os
import platform
from typing import Optional

from core import oui

# Constants
MAC_API_URL = "https://api.macvendors.com/"
CACHE_FILE = "vendor_cache.json"

# Logging Setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S"
)
logger = logging.getLogger("NetScan")

def get_os_type() -> str:
    """Returns 'Windows', 'Linux' or 'Darwin' (macOS)."""
    return platform.system()

class MacVendorLookup:
    """
    MAC vendor lookup. The bundled IEEE registry (core/oui.py) answers
    almost everything synchronously; prefixes it does not know fall back to a
    rate-limited background worker that respects the 1 request per second
    limit of macvendors.com.
    """
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        with cls._lock:
            if cls._instance is None:
                cls._instance = super(MacVendorLookup, cls).__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        
        self.queue = queue.Queue()
        self.cache = self._load_cache()
        self.running = True
        self.updated_callback = None
        
        # Start worker thread
        self.thread = threading.Thread(target=self._worker_loop, daemon=True)
        self.thread.start()

    def _load_cache(self) -> dict:
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, 'r') as f:
                    return json.load(f)
            except Exception:
                return {}
        return {}

    def _save_cache(self):
        try:
            with open(CACHE_FILE, 'w') as f:
                json.dump(self.cache, f)
        except Exception as e:
            logger.error(f"Failed to save vendor cache: {e}")

    def lookup(self, mac: str) -> str:
        """
        Request a vendor lookup. Returns cached value if available,
        otherwise returns 'Resolving...' and queues the request.
        """
        if not mac or mac == "Unknown":
            return ""

        mac = mac.upper().replace("-", ":")

        # Answer locally whenever possible: it is instant, works offline and
        # keeps the MAC off the network. Randomized addresses come first --
        # they have no vendor, whatever an earlier API lookup cached.
        if oui.is_randomized(mac):
            return oui.PRIVATE_ADDRESS
        vendor = oui.lookup(mac)
        if vendor:
            return vendor

        with self._lock:
            if mac in self.cache:
                return self.cache[mac]
        
        self.queue.put(mac)
        return "Resolving..."

    def set_callback(self, callback):
        """Callback(mac, vendor) to notify when a new vendor is found."""
        self.updated_callback = callback

    def _worker_loop(self):
        while self.running:
            try:
                mac = self.queue.get(timeout=1)
            except queue.Empty:
                continue

            with self._lock:
                if mac in self.cache:
                    continue

            # API Call
            vendor = self._fetch_vendor(mac)
            
            # Update Cache
            with self._lock:
                self.cache[mac] = vendor
            self._save_cache()
            
            # Notify UI
            if self.updated_callback:
                try:
                    self.updated_callback(mac, vendor)
                except Exception as e:
                    logger.error(f"Callback error: {e}")

            # Strict Rate Limit
            time.sleep(1.1)

    def _fetch_vendor(self, mac: str) -> str:
        try:
            url = f"{MAC_API_URL}{mac}"
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req) as response:
                return response.read().decode('utf-8')
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return "Unknown Vendor"
            return "Lookup Failed"
        except Exception as e:
            logger.error(f"Vendor API Error: {e}")
            return "Error"

    def stop(self):
        self.running = False
