import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import queue
import time
import csv
import logging
import platform
import sys
from core.network_scanner import NetworkScanner
from core.wifi_scanner import WifiScanner
from core.utils import MacVendorLookup, logger

class PopupMenu(tk.Toplevel):
    """A right-click menu built from plain widgets instead of tk.Menu.

    tk.Menu.post() raises a bare TclError under Aqua on Apple's system Tk
    8.5.9, so the context menu was unreachable on macOS however it was bound.
    The window setup here mirrors ttk::combobox::PopdownToplevel, whose
    popdown does work there, and behaves identically on Windows and X11.
    """

    _BG = "#ffffff"
    _FG = "#1a1a1a"
    _ACTIVE_BG = "#3478f6"
    _ACTIVE_FG = "#ffffff"
    _BORDER = "#b4b4b4"

    def __init__(self, master, items):
        super().__init__(master)
        self.withdraw()
        self._escape_binding = None

        if self.tk.call("tk", "windowingsystem") == "aqua":
            # The Mac window style is what makes the toplevel borderless and
            # floating; overrideredirect is neither needed nor sufficient here.
            try:
                self.tk.call("::tk::unsupported::MacWindowStyle", "style",
                             self._w, "help", "noActivates hideOnSuspend")
            except tk.TclError:
                # Tk 9.1 dropped MacWindowStyle; an empty style mask is its
                # way of asking for a window with no title bar or border.
                try:
                    self.tk.call("wm", "attributes", self._w, "-stylemask", "")
                    self.attributes("-topmost", True)
                except tk.TclError:
                    self.overrideredirect(True)
            self.resizable(False, False)
        else:
            self.overrideredirect(True)
            self.attributes("-topmost", True)

        border = tk.Frame(self, bg=self._BORDER)
        border.pack(fill="both", expand=True)
        body = tk.Frame(border, bg=self._BG)
        body.pack(fill="both", expand=True, padx=1, pady=1)

        for label, command in items:
            entry = tk.Label(body, text=label, anchor="w", padx=14, pady=4,
                             bg=self._BG, fg=self._FG)
            entry.pack(fill="x")
            entry.bind("<Enter>", self._highlight)
            entry.bind("<Leave>", self._unhighlight)
            entry.bind("<ButtonRelease-1>", lambda e, c=command: self._invoke(c))

        self.bind("<ButtonPress>", self._on_press)
        self.bind("<Escape>", lambda e: self.unpost())
        # A leaked global grab would freeze the desktop, so drop it if the menu
        # is ever unmapped or destroyed by something other than unpost().
        # <Unmap>/<Destroy> also reach us from the children, hence the guard.
        self.bind("<Unmap>", self._ungrab)
        self.bind("<Destroy>", self._ungrab)

    def post(self, x_root, y_root):
        """Show the menu at the given screen coordinates."""
        self.update_idletasks()
        width, height = self.winfo_reqwidth(), self.winfo_reqheight()
        # Pull back onto the screen when right-clicking near an edge
        x = max(0, min(x_root, self.winfo_screenwidth() - width))
        y = max(0, min(y_root, self.winfo_screenheight() - height))
        self.geometry("%dx%d+%d+%d" % (width, height, x, y))
        self.deiconify()
        self.lift()
        # The grab is taken here rather than from <Map>, which Tk may deliver a
        # turn or more later -- long enough for the first click to slip past.
        self.update_idletasks()
        self._grab()
        # Aqua's noActivates windows never take key focus, so Escape has to be
        # caught on the main window as well as on the menu itself.
        if self._escape_binding is None:
            self._escape_binding = self.master.bind("<Escape>", lambda e: self.unpost(), "+")

    def unpost(self):
        if self._escape_binding is not None:
            self.master.unbind("<Escape>", self._escape_binding)
            self._escape_binding = None
        self._ungrab()
        self.withdraw()

    def _invoke(self, command):
        self.unpost()
        command()

    def _highlight(self, event):
        event.widget.configure(bg=self._ACTIVE_BG, fg=self._ACTIVE_FG)

    def _unhighlight(self, event):
        event.widget.configure(bg=self._BG, fg=self._FG)

    def _on_press(self, event):
        # Under the grab every press in the app arrives here; dismiss only on
        # the ones that land outside the menu.
        target = self.winfo_containing(event.x_root, event.y_root)
        path = str(target) if target else ""
        if not (path == self._w or path.startswith(self._w + ".")):
            self.unpost()

    def _grab(self):
        try:
            self.grab_set_global()
        except tk.TclError:
            # A global grab can be refused; a local one still catches clicks
            # elsewhere in NetScan, which is where they realistically land.
            try:
                self.grab_set()
            except tk.TclError:
                pass

    def _ungrab(self, event=None):
        if event is not None and event.widget is not self:
            return
        try:
            self.grab_release()
        except tk.TclError:
            pass


class NetScanApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("NetScan")
        self.geometry("1150x600")
        
        # Style
        self.style = ttk.Style()
        self.style.theme_use("clam")

        # Core Modules
        self.net_scanner = NetworkScanner()
        self.wifi_scanner = WifiScanner()
        self.vendor_lookup = MacVendorLookup()
        
        # Setup Vendor Callback
        self.vendor_lookup.set_callback(self.update_vendor_in_ui)
        
        # UI Layout
        self.create_widgets()
        
        # Initial Data
        self.populate_interfaces()

    def create_widgets(self):
        # Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill='both', expand=True, padx=5, pady=5)
        
        # Tab 1: Host Scanner
        self.tab_host = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_host, text="Host Scanner")
        self.setup_host_tab()
        
        # Tab 2: WiFi Scanner
        self.tab_wifi = ttk.Frame(self.notebook)
        self.notebook.add(self.tab_wifi, text="WiFi Scanner")
        self.setup_wifi_tab()
        
        # Context Menus. The two tabs name their first two columns
        # differently, so each tree gets its own labels.
        self.menu_host = PopupMenu(self, [
            ("Copy IP", lambda: self.copy_selection("IP")),
            ("Copy MAC", lambda: self.copy_selection("MAC")),
            ("Copy Name", lambda: self.copy_selection("Name")),
            ("Copy Row", lambda: self.copy_selection("row")),
        ])
        self.menu_wifi = PopupMenu(self, [
            ("Copy SSID", lambda: self.copy_selection("SSID")),
            ("Copy BSSID", lambda: self.copy_selection("BSSID")),
            ("Copy Row", lambda: self.copy_selection("row")),
        ])

    def setup_host_tab(self):
        # Controls Frame
        controls = ttk.Frame(self.tab_host)
        controls.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(controls, text="Interface:").pack(side='left', padx=5)
        self.iface_combo = ttk.Combobox(controls, state="readonly", width=50)
        self.iface_combo.pack(side='left', padx=5, fill='x', expand=True)
        
        self.btn_host_scan = ttk.Button(controls, text="Start Scan", command=self.toggle_host_scan)
        self.btn_host_scan.pack(side='left', padx=5)
        
        ttk.Button(controls, text="Export CSV", command=lambda: self.export_csv(self.tree_host)).pack(side='right', padx=5)
        
        # Progress
        self.progress_host = ttk.Progressbar(controls, orient='horizontal', mode='determinate')
        self.progress_host.pack(side='left', fill='x', expand=True, padx=10)
        
        # Treeview
        columns = ("IP", "Name", "Type", "Vendor", "Model", "MAC", "Hostname")
        self.tree_host = ttk.Treeview(self.tab_host, columns=columns, show='headings')
        self.host_rows = {}  # IP -> tree item id, so later evidence updates the row

        # Column Config
        widths = {"IP": 110, "Name": 210, "Type": 150, "Vendor": 200,
                  "Model": 170, "MAC": 135, "Hostname": 170}
        
        for col in columns:
            self.tree_host.heading(col, text=col, 
                                   command=lambda c=col: self.treeview_sort_column(self.tree_host, c, False))
            self.tree_host.column(col, width=widths.get(col, 150), anchor="w")
        
        self.tree_host.pack(fill='both', expand=True, padx=5, pady=5)
        self.tree_host.bind("<Button-3>", self.show_context_menu)
        self.tree_host.bind("<Button-2>", self.show_context_menu)  # BIND: right-click on Aqua
        
        # Status Bar
        self.status_host = ttk.Label(self.tab_host, text="Ready")
        self.status_host.pack(fill='x', padx=5, pady=2)
        # Scan notes can be a sentence or two; wrap rather than clip them
        self.tab_host.bind("<Configure>", lambda e: self.status_host.config(
            wraplength=max(200, e.width - 20)) if e.widget is self.tab_host else None)

    def setup_wifi_tab(self):
        # Controls
        controls = ttk.Frame(self.tab_wifi)
        controls.pack(fill='x', padx=5, pady=5)
        
        ttk.Label(controls, text="Adapter:").pack(side='left', padx=5)
        self.wifi_combo = ttk.Combobox(controls, state="readonly", width=30)
        self.wifi_combo.pack(side='left', padx=5)
        
        self.btn_wifi_scan = ttk.Button(controls, text="Scan WiFi", command=self.start_wifi_scan)
        self.btn_wifi_scan.pack(side='left', padx=5)
        
        ttk.Button(controls, text="Export CSV", command=lambda: self.export_csv(self.tree_wifi)).pack(side='right', padx=5)

        # Treeview
        columns = ("SSID", "BSSID", "Signal", "Channel", "Security", "Vendor")
        self.tree_wifi = ttk.Treeview(self.tab_wifi, columns=columns, show='headings')
        
        # Column Config
        wifi_widths = {
            "SSID": 200, "BSSID": 140, "Signal": 80, 
            "Channel": 60, "Security": 100, "Vendor": 200
        }

        for col in columns:
            self.tree_wifi.heading(col, text=col, 
                                   command=lambda c=col: self.treeview_sort_column(self.tree_wifi, c, False))
            self.tree_wifi.column(col, width=wifi_widths.get(col, 100), anchor="w")
        
        self.tree_wifi.pack(fill='both', expand=True, padx=5, pady=5)
        self.tree_wifi.bind("<Button-3>", self.show_context_menu)
        self.tree_wifi.bind("<Button-2>", self.show_context_menu)  # BIND: right-click on Aqua
        
        self.status_wifi = ttk.Label(self.tab_wifi, text="Ready")
        self.status_wifi.pack(fill='x', padx=5, pady=2)

    def populate_interfaces(self):
        # Host Interfaces
        ifaces = self.net_scanner.get_interfaces()
        values = [f"{i['name']} ({i['ip']}/{i['netmask']})" for i in ifaces]
        self.iface_combo['values'] = values
        if values:
            self.iface_combo.current(0)
            # Dynamic width
            max_len = max([len(v) for v in values]) if values else 20
            self.iface_combo.config(width=max_len + 5)
            
        # WiFi Adapters
        adapters = self.wifi_scanner.get_adapters()
        self.wifi_combo['values'] = adapters
        if adapters:
            self.wifi_combo.current(0)
            # Dynamic width
            max_len_wifi = max([len(v) for v in adapters]) if adapters else 20
            self.wifi_combo.config(width=max_len_wifi + 5)
    
    # --- Host Scanning ---
    def toggle_host_scan(self):
        if not self.net_scanner.is_scanning:
            # Start
            selection = self.iface_combo.get()
            if not selection:
                return
            
            # Parse Selection
            # Format: Name (IP/Netmask)
            try:
                ip_part = selection.split("(")[1].rstrip(")")
                ip, netmask = ip_part.split("/")
            except:
                messagebox.showerror("Error", "Invalid Interface Selection")
                return

            self.btn_host_scan.config(text="Stop Scan")
            self.tree_host.delete(*self.tree_host.get_children())
            self.host_rows.clear()
            self.progress_host['value'] = 0
            self.status_host.config(text=f"Scanning {ip}/{netmask}...")
            
            # Start Thread
            threading.Thread(target=self._run_host_scan, args=(ip, netmask), daemon=True).start()
        else:
            # Stop
            self.net_scanner.stop_scan()
            self.btn_host_scan.config(text="Stopping...")

    def _run_host_scan(self, ip, netmask):
        def on_host_found(host):
            self.after(0, self.add_host_row, host)
        
        def on_progress(current, total):
            self.after(0, self.update_host_progress, current, total)
            
        def on_status(text):
            self.after(0, lambda: self.status_host.config(text=text))

        self.net_scanner.scan_subnet(ip, netmask, callback=on_host_found,
                                     progress_callback=on_progress, status_callback=on_status)
        self.after(0, self.on_host_scan_complete)

    def update_host_progress(self, current, total):
        self.progress_host['maximum'] = total
        self.progress_host['value'] = current
        percent = int((current / total) * 100)
        self.status_host.config(text=f"Scanning... {percent}% ({current}/{total})")

    def add_host_row(self, host):
        """Insert the host, or refresh its row if the scanner has learned more."""
        values = (
            host['ip'], host.get('name', ''), host.get('type', ''),
            # The scanner fills vendor from the offline registry; the lookup
            # worker covers the few prefixes that registry does not know.
            host.get('vendor') or self.vendor_lookup.lookup(host['mac']),
            host.get('model', ''), host['mac'], host['hostname'],
        )
        row_id = self.host_rows.get(host['ip'])
        if row_id and self.tree_host.exists(row_id):
            self.tree_host.item(row_id, values=values)
            return
        row_id = self.tree_host.insert("", "end", values=values)
        self.host_rows[host['ip']] = row_id
        # Auto-scroll?
        self.tree_host.see(row_id)

    def on_host_scan_complete(self):
        self.btn_host_scan.config(text="Start Scan")
        if self.net_scanner.stop_event.is_set():
            self.status_host.config(text=f"Scan stopped. Found {len(self.host_rows)} devices.")
        else:
            status = f"Scan Complete. Found {len(self.host_rows)} devices."
            if self.net_scanner.last_scan_note:
                status += "  " + self.net_scanner.last_scan_note
            self.status_host.config(text=status)
        self.progress_host['value'] = 0

    # --- WiFi Scanning ---
    def start_wifi_scan(self):
        adapter = self.wifi_combo.get()
        self.status_wifi.config(text="Scanning WiFi networks...")
        self.tree_wifi.delete(*self.tree_wifi.get_children())
        
        threading.Thread(target=self._run_wifi_scan, args=(adapter,), daemon=True).start()

    def _run_wifi_scan(self, adapter):
        networks = self.wifi_scanner.scan_networks(adapter)
        self.after(0, self.populate_wifi_tree, networks)

    def populate_wifi_tree(self, networks):
        for net in networks:
            self.tree_wifi.insert("", "end", values=(
                net['ssid'], 
                net['bssid'], 
                net['signal'], 
                net['channel'], 
                net['security'],
                self.vendor_lookup.lookup(net['bssid'])
            ))
        status = f"Scan Complete. Found {len(networks)} networks."
        note = getattr(self.wifi_scanner, "last_scan_note", "")
        if note:
            status += "  " + note
        self.status_wifi.config(text=status)

    # --- Vendor Updates ---
    def update_vendor_in_ui(self, mac, vendor):
        # Update both trees
        # This is expensive O(N) but N is small (255 hosts). 
        # Better: store row IDs? For now, iterate matches.
        
        # Helper to update tree. MacVendorLookup keys on the upper-case,
        # colon-separated form, but the trees hold whatever the scanner
        # produced -- netsh prints BSSIDs lower-case -- so compare normalized
        # or the WiFi Vendor column stays stuck on "Resolving...".
        def normalize(addr):
            return addr.upper().replace("-", ":")

        def update_tree(tree, mac_col):
            for item in tree.get_children():
                current = tree.set(item, mac_col)
                if current and normalize(current) == mac:
                    tree.set(item, "Vendor", vendor)

        self.after(0, lambda: update_tree(self.tree_host, "MAC"))
        self.after(0, lambda: update_tree(self.tree_wifi, "BSSID"))

    # --- Features ---
    def show_context_menu(self, event):
        self._last_tree_click_x = event.x
        self._last_tree_click_y = event.y
        self._last_tree_widget = event.widget
        
        # Select row under mouse if not selected
        item = event.widget.identify_row(event.y)
        if item and item not in event.widget.selection():
            event.widget.selection_set(item)
            
        if event.widget.selection():
            menu = self.menu_wifi if event.widget is self.tree_wifi else self.menu_host
            menu.post(event.x_root, event.y_root)

    def copy_selection(self, mode):
        tree = self._last_tree_widget
        selection = tree.selection()
        if not selection: return
        
        # mode is "row" or the name of the column to copy; each tree's menu
        # only offers columns that tree has.
        data = []
        for item in selection:
            if mode == "row":
                data.append(", ".join(tree.item(item, 'values')))
            else:
                data.append(tree.set(item, mode))
        
        text = "\n".join(data)
        self.clipboard_clear()
        self.clipboard_append(text)

    def export_csv(self, tree):
        filename = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
        if not filename: return
        
        try:
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                # Headers
                columns = [tree.heading(col, "text") for col in tree["columns"]]
                writer.writerow(columns)
                # Data
                for item in tree.get_children():
                    writer.writerow(tree.item(item, "values"))
            messagebox.showinfo("Export", "Export Successful!")
        except Exception as e:
            messagebox.showerror("Export Error", str(e))

    def treeview_sort_column(self, tv, col, reverse):
        l = [(tv.set(k, col), k) for k in tv.get_children('')]
        
        # Try to sort as addresses (so .9 precedes .10), then as numbers
        # (e.g. Signal, Channel), then as text
        def as_address(t):
            parts = t[0].split('.')
            if len(parts) != 4:
                raise ValueError(t[0])
            return tuple(int(p) for p in parts)

        def as_number(t):
            return int(str(t[0]).replace(' dBm', '').replace('%', ''))

        for key in (as_address, as_number, lambda t: t[0].lower()):
            try:
                l.sort(key=key, reverse=reverse)
                break
            except ValueError:
                continue

        for index, (val, k) in enumerate(l):
            tv.move(k, '', index)

        tv.heading(col, command=lambda: self.treeview_sort_column(tv, col, not reverse))



def check_tk_version():
    """Warn when running on a Tk that cannot draw.

    Apple's system Tk 8.5.9 (what /usr/bin/python3 links against) has no
    working drawing pipeline on current macOS: the window and native buttons
    appear, but everything Tk renders itself -- frame backgrounds, labels,
    entries, canvas items and every ttk widget -- comes out blank. There is no
    workaround from inside the application, so say so plainly rather than
    leaving the user staring at an empty window.
    """
    if platform.system() != "Darwin" or tk.TkVersion >= 8.6:
        return
    sys.stderr.write(
        "\n"
        "NetScan: this Python is linked against Tk %s, which cannot draw on\n"
        "current macOS -- the window will come up blank. Tk 8.6 or newer is\n"
        "required. Either of these gives you one:\n"
        "\n"
        "    brew install python-tk@3.13 && python3.13 main.py\n"
        "    https://www.python.org/downloads/macos/  (installer bundles Tk 8.6)\n"
        "\n" % tk.TkVersion
    )


if __name__ == "__main__":
    check_tk_version()
    app = NetScanApp()
    app.mainloop()
