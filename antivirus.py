"""
PyGuard AV - a signature-based file scanner with a GUI.

What this actually is: a local file scanner that computes SHA256 hashes of
files and checks them against (a) a local signature database and (b)
VirusTotal's public hash-lookup API, so you can grow that local database
over time. It is a supplementary tool for spot-checking files, NOT a
replacement for real-time protection like Windows Defender - it has no
kernel-level hooks, no heuristic/behavioral engine, and no real-time
monitoring. Keep your real antivirus running alongside it.

Requires only the Python standard library (tested on Python 3.12).
"""

import ctypes
import hashlib
import json
import os
import queue
import shutil
import string
import sys
import threading
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime
from tkinter import (
    BOTH, END, LEFT, RIGHT, TOP, X, Y, StringVar, BooleanVar,
    Tk, Toplevel, Menu, filedialog, messagebox
)
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
SIGNATURES_PATH = os.path.join(BASE_DIR, "signatures.json")
LOG_PATH = os.path.join(BASE_DIR, "antivirus_log.txt")
CRASH_LOG_PATH = os.path.join(BASE_DIR, "crash_log.txt")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
QUARANTINE_INDEX_PATH = os.path.join(QUARANTINE_DIR, "quarantine_index.json")

VT_API_URL = "https://www.virustotal.com/api/v3/files/{}"
VT_RATE_LIMIT_SECONDS = 16  # public VT API allows ~4 requests/minute
MAX_FILE_SIZE = 2 * 1024 ** 3  # 2 GB - skip larger files to keep scans moving
SKIP_DIR_NAMES = {"System Volume Information", "$Recycle.Bin"}


# --------------------------------------------------------------------------
# JSON helpers
# --------------------------------------------------------------------------

def load_json_safe(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return default


def save_json(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, path)


def log_line(msg):
    line = f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    return line


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

class Config:
    def __init__(self):
        self.data = load_json_safe(CONFIG_PATH, {"vt_api_key": ""})

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        self.data[key] = value
        save_json(CONFIG_PATH, self.data)


# --------------------------------------------------------------------------
# Signature database
# --------------------------------------------------------------------------

class SignatureDB:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.entries = {}
        self.load()

    def load(self):
        data = load_json_safe(self.path, {"signatures": []})
        with self.lock:
            self.entries = {}
            for item in data.get("signatures", []):
                h = str(item.get("sha256", "")).lower().strip()
                if h:
                    self.entries[h] = item

    def save(self):
        with self.lock:
            data = {"signatures": list(self.entries.values())}
        save_json(self.path, data)

    def lookup(self, sha256_hash):
        with self.lock:
            return self.entries.get(sha256_hash.lower())

    def add(self, sha256_hash, name, source, detail=""):
        entry = {
            "sha256": sha256_hash.lower(),
            "name": name or "Unknown threat",
            "source": source,
            "detail": detail,
            "added": datetime.now().isoformat(timespec="seconds"),
        }
        with self.lock:
            self.entries[sha256_hash.lower()] = entry
        self.save()

    def remove(self, sha256_hash):
        with self.lock:
            self.entries.pop(sha256_hash.lower(), None)
        self.save()

    def all(self):
        with self.lock:
            return list(self.entries.values())

    def count(self):
        with self.lock:
            return len(self.entries)


# --------------------------------------------------------------------------
# Hashing
# --------------------------------------------------------------------------

def sha256_of_file(path, chunk_size=65536):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# VirusTotal client
# --------------------------------------------------------------------------

class VTError(Exception):
    def __init__(self, kind, message):
        self.kind = kind
        super().__init__(message)


def vt_lookup_hash(api_key, sha256_hash, timeout=15):
    if not api_key:
        raise VTError("no_key", "No VirusTotal API key configured. Add one under Settings.")

    url = VT_API_URL.format(sha256_hash)
    req = urllib.request.Request(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise VTError("not_found", "Hash not found in VirusTotal's database.")
        if e.code == 401:
            raise VTError("invalid_key", "VirusTotal rejected the API key (invalid or expired).")
        if e.code == 429:
            raise VTError("rate_limited", "VirusTotal rate limit exceeded. Wait and try again.")
        raise VTError("http_error", f"VirusTotal HTTP error {e.code}: {e.reason}")
    except urllib.error.URLError as e:
        raise VTError("network_error", f"Network error contacting VirusTotal: {e.reason}")
    except TimeoutError:
        raise VTError("network_error", "Timed out contacting VirusTotal.")

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        raise VTError("parse_error", "Could not parse VirusTotal's response.")

    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) or {}
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    threat_label = None
    classification = attrs.get("popular_threat_classification")
    if isinstance(classification, dict):
        threat_label = classification.get("suggested_threat_label")
    name = threat_label or attrs.get("meaningful_name") or "Unclassified detection"

    return {
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": sum(stats.values()) if stats else 0,
        "suggested_name": name,
        "stats": stats,
    }


# --------------------------------------------------------------------------
# Quarantine
# --------------------------------------------------------------------------

def quarantine_file(path):
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    index = load_json_safe(QUARANTINE_INDEX_PATH, {"items": []})
    dest_name = f"{int(time.time() * 1000)}_{os.path.basename(path)}.quarantine"
    dest_path = os.path.join(QUARANTINE_DIR, dest_name)
    shutil.move(path, dest_path)
    index.setdefault("items", []).append({
        "original_path": path,
        "quarantined_path": dest_path,
        "date": datetime.now().isoformat(timespec="seconds"),
    })
    save_json(QUARANTINE_INDEX_PATH, index)
    return dest_path


# --------------------------------------------------------------------------
# Scan path helpers
# --------------------------------------------------------------------------

def get_quick_scan_paths():
    paths = []
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        p = os.environ.get(var)
        if p and os.path.isdir(p) and p not in paths:
            paths.append(p)
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        programs = os.path.join(local_app, "Programs")
        if os.path.isdir(programs) and programs not in paths:
            paths.append(programs)
    return paths


def get_full_scan_paths():
    if os.name != "nt":
        return ["/"]
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for i, letter in enumerate(string.ascii_uppercase):
        if bitmask & (1 << i):
            drive = f"{letter}:\\"
            if os.path.exists(drive):
                drives.append(drive)
    return drives


# --------------------------------------------------------------------------
# Scanning workers (run on background threads)
# --------------------------------------------------------------------------

def scan_worker(scan_paths, sig_db, result_queue, stop_event, scan_finished_flag, vt_q):
    scanned = 0
    threats = 0
    errors = 0
    skipped = 0

    def on_walk_error(exc):
        nonlocal errors
        errors += 1

    try:
        for base in scan_paths:
            for root, dirs, files in os.walk(base, topdown=True, onerror=on_walk_error):
                if stop_event.is_set():
                    break
                dirs[:] = [d for d in dirs if d not in SKIP_DIR_NAMES]

                for fname in files:
                    if stop_event.is_set():
                        break
                    fpath = os.path.join(root, fname)

                    try:
                        size = os.path.getsize(fpath)
                    except OSError:
                        errors += 1
                        continue

                    if size > MAX_FILE_SIZE:
                        skipped += 1
                        continue

                    try:
                        digest = sha256_of_file(fpath)
                    except (OSError, PermissionError):
                        errors += 1
                        continue

                    scanned += 1
                    match = sig_db.lookup(digest)
                    if match:
                        threats += 1
                        result_queue.put(("scan_result", fpath, match.get("name", "Unknown threat"), digest))
                    elif vt_q is not None:
                        vt_q.put((fpath, digest))

                    if scanned % 25 == 0:
                        result_queue.put(("progress", scanned, threats, errors, skipped))
                if stop_event.is_set():
                    break
    except Exception as e:
        result_queue.put(("log", f"Scan aborted due to unexpected error: {e}"))
    finally:
        scan_finished_flag.set()
        result_queue.put(("progress", scanned, threats, errors, skipped))
        result_queue.put(("scan_done", scanned, threats, errors, skipped))


def vt_worker(vt_q, result_queue, api_key, stop_event, sig_db, scan_finished_flag):
    checked = 0
    try:
        while True:
            if stop_event.is_set():
                break
            try:
                fpath, digest = vt_q.get(timeout=1)
            except queue.Empty:
                if scan_finished_flag.is_set() and vt_q.empty():
                    break
                continue

            try:
                res = vt_lookup_hash(api_key, digest)
            except VTError as e:
                result_queue.put(("log", f"VirusTotal check skipped for {fpath}: {e}"))
                if stop_event.wait(VT_RATE_LIMIT_SECONDS):
                    break
                continue

            checked += 1
            if res["malicious"] > 0 or res["suspicious"] > 0:
                sig_db.add(digest, res["suggested_name"], "VirusTotal",
                           f"{res['malicious']}/{res['total_engines']} engines flagged this hash")
                result_queue.put(("scan_result", fpath, f"VT: {res['suggested_name']}", digest))
                result_queue.put(("sig_added",))
            else:
                result_queue.put(("log", f"VirusTotal: {fpath} looks clean ({res['total_engines']} engines)"))

            if stop_event.wait(VT_RATE_LIMIT_SECONDS):
                break
    except Exception as e:
        result_queue.put(("log", f"VirusTotal worker stopped due to unexpected error: {e}"))
    finally:
        result_queue.put(("log", f"VirusTotal auto-check finished ({checked} hashes checked)."))
        result_queue.put(("vt_done",))


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------

class App(Tk):
    def __init__(self):
        super().__init__()
        self.title("PyGuard AV")
        self.geometry("980x620")
        self.minsize(760, 480)

        self.config_store = Config()
        self.sig_db = SignatureDB(SIGNATURES_PATH)

        self.result_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scan_finished_flag = threading.Event()
        self.vt_queue = None
        self.scanning = False
        self._scan_done_seen = True
        self._vt_done_seen = True

        self.scan_mode = StringVar(value="quick")
        self.custom_path_var = StringVar(value="")
        self.vt_auto_var = BooleanVar(value=False)
        self.status_var = StringVar(value="Idle")
        self.hash_input_var = StringVar(value="")

        self._build_menu()
        self._build_tabs()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._poll_queue)
        self._refresh_sig_tree()
        self.append_log(log_line("PyGuard AV started."))

    # ---- menu -----------------------------------------------------------

    def _build_menu(self):
        menubar = Menu(self)
        file_menu = Menu(menubar, tearoff=0)
        file_menu.add_command(label="Settings...", command=self._open_settings)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self._on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        help_menu = Menu(menubar, tearoff=0)
        help_menu.add_command(label="About", command=self._show_about)
        menubar.add_cascade(label="Help", menu=help_menu)
        self.config(menu=menubar)

    def _show_about(self):
        messagebox.showinfo(
            "About PyGuard AV",
            "PyGuard AV\n\n"
            "A local signature-based file scanner: it hashes files (SHA256) and "
            "checks them against a local signature database and, optionally, "
            "VirusTotal's public API.\n\n"
            "This is a supplementary scanning tool, not a replacement for real-time "
            "antivirus protection (e.g. Windows Defender). Keep your primary "
            "antivirus enabled."
        )

    def _open_settings(self):
        win = Toplevel(self)
        win.title("Settings")
        win.geometry("480x180")
        win.transient(self)
        win.grab_set()

        ttk.Label(win, text="VirusTotal API key:").pack(anchor="w", padx=12, pady=(16, 2))
        key_var = StringVar(value=self.config_store.get("vt_api_key", ""))
        entry = ttk.Entry(win, textvariable=key_var, width=55)
        entry.pack(padx=12, fill=X)

        ttk.Label(
            win,
            text="Get a free key at virustotal.com after signing up, then paste it here.\n"
                 "Stored locally in config.json (plain text) for this app's use only.",
            foreground="#555",
            justify=LEFT,
        ).pack(anchor="w", padx=12, pady=(6, 10))

        def save_and_close():
            self.config_store.set("vt_api_key", key_var.get().strip())
            self.append_log(log_line("Settings saved."))
            win.destroy()

        btn_frame = ttk.Frame(win)
        btn_frame.pack(pady=10)
        ttk.Button(btn_frame, text="Save", command=save_and_close).pack(side=LEFT, padx=6)
        ttk.Button(btn_frame, text="Cancel", command=win.destroy).pack(side=LEFT, padx=6)

    # ---- tabs -------------------------------------------------------------

    def _build_tabs(self):
        notebook = ttk.Notebook(self)
        notebook.pack(fill=BOTH, expand=True)

        self.scan_tab = ttk.Frame(notebook)
        self.sig_tab = ttk.Frame(notebook)
        self.log_tab = ttk.Frame(notebook)
        notebook.add(self.scan_tab, text="Scan")
        notebook.add(self.sig_tab, text="Signatures")
        notebook.add(self.log_tab, text="Log")

        self._build_scan_tab()
        self._build_sig_tab()
        self._build_log_tab()

    def _build_scan_tab(self):
        top = ttk.Frame(self.scan_tab)
        top.pack(fill=X, padx=10, pady=10)

        ttk.Radiobutton(top, text="Quick scan (installed programs)", variable=self.scan_mode,
                         value="quick").grid(row=0, column=0, sticky="w")
        ttk.Radiobutton(top, text="Full system scan (all drives)", variable=self.scan_mode,
                         value="full").grid(row=1, column=0, sticky="w")
        ttk.Radiobutton(top, text="Custom folder:", variable=self.scan_mode,
                         value="custom").grid(row=2, column=0, sticky="w")

        path_entry = ttk.Entry(top, textvariable=self.custom_path_var, width=50)
        path_entry.grid(row=2, column=1, padx=6)
        ttk.Button(top, text="Browse...", command=self._browse_custom_path).grid(row=2, column=2)

        ttk.Checkbutton(
            top,
            text="Also check unknown files against VirusTotal (slow, rate-limited)",
            variable=self.vt_auto_var,
        ).grid(row=3, column=0, columnspan=3, sticky="w", pady=(8, 0))

        btn_frame = ttk.Frame(self.scan_tab)
        btn_frame.pack(fill=X, padx=10)
        self.start_btn = ttk.Button(btn_frame, text="Start Scan", command=self.start_scan)
        self.start_btn.pack(side=LEFT)
        self.stop_btn = ttk.Button(btn_frame, text="Stop Scan", command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side=LEFT, padx=6)

        self.progress = ttk.Progressbar(self.scan_tab, mode="indeterminate")
        self.progress.pack(fill=X, padx=10, pady=(10, 2))
        ttk.Label(self.scan_tab, textvariable=self.status_var).pack(anchor="w", padx=10)

        columns = ("path", "status", "detail", "hash")
        self.tree = ttk.Treeview(self.scan_tab, columns=columns, show="headings", selectmode="extended")
        for col, width in zip(columns, (420, 140, 260, 120)):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill=BOTH, expand=True, padx=10, pady=10)

        result_btns = ttk.Frame(self.scan_tab)
        result_btns.pack(fill=X, padx=10, pady=(0, 10))
        ttk.Button(result_btns, text="Quarantine Selected", command=self._quarantine_selected).pack(side=LEFT)
        ttk.Button(result_btns, text="Delete Selected Permanently", command=self._delete_selected).pack(side=LEFT, padx=6)
        ttk.Button(result_btns, text="Open Containing Folder", command=self._open_selected_folder).pack(side=LEFT)
        ttk.Button(result_btns, text="Clear Results", command=lambda: self.tree.delete(*self.tree.get_children())).pack(side=RIGHT)

    def _build_sig_tab(self):
        top = ttk.Frame(self.sig_tab)
        top.pack(fill=X, padx=10, pady=10)

        self.sig_count_var = StringVar(value="Local signature database: 0 entries")
        ttk.Label(top, textvariable=self.sig_count_var, font=("", 10, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")

        ttk.Label(top, text="SHA256 hash:").grid(row=1, column=0, sticky="w", pady=(8, 0))
        hash_entry = ttk.Entry(top, textvariable=self.hash_input_var, width=55)
        hash_entry.grid(row=2, column=0, columnspan=2, sticky="w")
        ttk.Button(top, text="Browse file...", command=self._browse_hash_file).grid(row=2, column=2, padx=6)

        action_frame = ttk.Frame(top)
        action_frame.grid(row=3, column=0, columnspan=3, sticky="w", pady=8)
        ttk.Button(action_frame, text="Check with VirusTotal", command=self._check_vt).pack(side=LEFT)
        ttk.Button(action_frame, text="Add Manually...", command=self._add_manual_signature).pack(side=LEFT, padx=6)
        ttk.Button(action_frame, text="Remove Selected", command=self._remove_selected_signature).pack(side=LEFT)
        ttk.Button(action_frame, text="Refresh", command=self._refresh_sig_tree).pack(side=LEFT, padx=6)

        columns = ("hash", "name", "source", "added")
        self.sig_tree = ttk.Treeview(self.sig_tab, columns=columns, show="headings", selectmode="extended")
        for col, width in zip(columns, (280, 260, 140, 160)):
            self.sig_tree.heading(col, text=col.capitalize())
            self.sig_tree.column(col, width=width, anchor="w")
        self.sig_tree.pack(fill=BOTH, expand=True, padx=10, pady=10)

    def _build_log_tab(self):
        self.log_widget = ScrolledText(self.log_tab, state="disabled", wrap="word")
        self.log_widget.pack(fill=BOTH, expand=True, padx=10, pady=10)

    # ---- logging ------------------------------------------------------

    def append_log(self, line):
        self.log_widget.configure(state="normal")
        self.log_widget.insert(END, line + "\n")
        self.log_widget.see(END)
        self.log_widget.configure(state="disabled")

    # ---- scan tab actions -----------------------------------------------

    def _browse_custom_path(self):
        path = filedialog.askdirectory()
        if path:
            self.custom_path_var.set(path)
            self.scan_mode.set("custom")

    def start_scan(self):
        if self.scanning:
            return

        mode = self.scan_mode.get()
        if mode == "custom":
            path = self.custom_path_var.get().strip()
            if not path or not os.path.isdir(path):
                messagebox.showerror("Invalid path", "Please choose a valid folder to scan.")
                return
            scan_paths = [path]
        elif mode == "quick":
            scan_paths = get_quick_scan_paths()
            if not scan_paths:
                messagebox.showwarning("No paths found", "Could not locate standard Program Files folders.")
                return
        else:
            if not messagebox.askyesno("Full System Scan", "A full system scan can take a long time. Continue?"):
                return
            scan_paths = get_full_scan_paths()

        vt_enabled = self.vt_auto_var.get()
        api_key = self.config_store.get("vt_api_key", "")
        if vt_enabled and not api_key:
            messagebox.showwarning("No API key", "VirusTotal auto-check requires an API key (see Settings). Continuing without it.")
            vt_enabled = False

        self.tree.delete(*self.tree.get_children())
        self.stop_event.clear()
        self.scan_finished_flag.clear()
        self.scanning = True
        self._scan_done_seen = False
        self._vt_done_seen = not vt_enabled
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.progress.start(10)
        self.status_var.set("Scanning...")
        self.append_log(log_line(f"Scan started ({mode}) over: {', '.join(scan_paths)}"))

        self.vt_queue = queue.Queue() if vt_enabled else None

        threading.Thread(
            target=scan_worker,
            args=(scan_paths, self.sig_db, self.result_queue, self.stop_event, self.scan_finished_flag, self.vt_queue),
            daemon=True,
        ).start()

        if vt_enabled:
            threading.Thread(
                target=vt_worker,
                args=(self.vt_queue, self.result_queue, api_key, self.stop_event, self.sig_db, self.scan_finished_flag),
                daemon=True,
            ).start()

    def stop_scan(self):
        if not self.scanning:
            return
        self.stop_event.set()
        self.status_var.set("Stopping...")

    def _finish_scan_ui(self):
        self.scanning = False
        self.progress.stop()
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.status_var.set("Scan finished.")
        self.append_log(log_line("Scan finished."))
        self._refresh_sig_tree()

    def _selected_paths(self):
        return list(self.tree.selection())

    def _quarantine_selected(self):
        paths = self._selected_paths()
        if not paths:
            return
        if not messagebox.askyesno("Quarantine", f"Move {len(paths)} file(s) to quarantine?"):
            return
        for path in paths:
            try:
                dest = quarantine_file(path)
                self.append_log(log_line(f"Quarantined {path} -> {dest}"))
                self.tree.set(path, "status", "Quarantined")
            except (OSError, shutil.Error) as e:
                self.append_log(log_line(f"Failed to quarantine {path}: {e}"))
                messagebox.showerror("Quarantine failed", f"Could not quarantine:\n{path}\n\n{e}")

    def _delete_selected(self):
        paths = self._selected_paths()
        if not paths:
            return
        if not messagebox.askyesno("Delete permanently", f"Permanently delete {len(paths)} file(s)? This cannot be undone."):
            return
        for path in paths:
            try:
                os.remove(path)
                self.append_log(log_line(f"Deleted {path}"))
                self.tree.delete(path)
            except OSError as e:
                self.append_log(log_line(f"Failed to delete {path}: {e}"))
                messagebox.showerror("Delete failed", f"Could not delete:\n{path}\n\n{e}")

    def _open_selected_folder(self):
        paths = self._selected_paths()
        if not paths:
            return
        folder = os.path.dirname(paths[0])
        try:
            os.startfile(folder)
        except OSError as e:
            messagebox.showerror("Error", f"Could not open folder:\n{folder}\n\n{e}")

    # ---- signature tab actions --------------------------------------------

    def _refresh_sig_tree(self):
        self.sig_tree.delete(*self.sig_tree.get_children())
        for entry in self.sig_db.all():
            self.sig_tree.insert("", "end", iid=entry["sha256"], values=(
                entry["sha256"], entry.get("name", ""), entry.get("source", ""), entry.get("added", "")
            ))
        self.sig_count_var.set(f"Local signature database: {self.sig_db.count()} entries")

    def _browse_hash_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        try:
            digest = sha256_of_file(path)
            self.hash_input_var.set(digest)
            self.append_log(log_line(f"Hashed {path}: {digest}"))
        except OSError as e:
            messagebox.showerror("Error", f"Could not read file:\n{path}\n\n{e}")

    def _check_vt(self):
        digest = self.hash_input_var.get().strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            messagebox.showerror("Invalid hash", "Enter a valid 64-character SHA256 hash, or browse a file to hash it.")
            return
        api_key = self.config_store.get("vt_api_key", "")
        if not api_key:
            messagebox.showwarning("No API key", "Add a VirusTotal API key under File > Settings first.")
            return

        def worker():
            try:
                res = vt_lookup_hash(api_key, digest)
            except VTError as e:
                self.result_queue.put(("log", f"VirusTotal check failed: {e}"))
                self.result_queue.put(("vt_manual_error", str(e)))
                return
            self.result_queue.put(("vt_manual_result", digest, res))

        threading.Thread(target=worker, daemon=True).start()
        self.append_log(log_line(f"Checking hash with VirusTotal: {digest}"))

    def _add_manual_signature(self):
        digest = self.hash_input_var.get().strip().lower()
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            messagebox.showerror("Invalid hash", "Enter a valid 64-character SHA256 hash first.")
            return

        win = Toplevel(self)
        win.title("Add signature")
        win.geometry("380x140")
        win.transient(self)
        win.grab_set()
        ttk.Label(win, text="Threat name:").pack(anchor="w", padx=12, pady=(16, 2))
        name_var = StringVar(value="")
        ttk.Entry(win, textvariable=name_var, width=45).pack(padx=12)

        def save():
            name = name_var.get().strip() or "Manually added signature"
            self.sig_db.add(digest, name, "Manual", "")
            self.append_log(log_line(f"Added manual signature: {digest} ({name})"))
            self._refresh_sig_tree()
            win.destroy()

        ttk.Button(win, text="Add", command=save).pack(pady=14)

    def _remove_selected_signature(self):
        selected = list(self.sig_tree.selection())
        for digest in selected:
            self.sig_db.remove(digest)
            self.append_log(log_line(f"Removed signature: {digest}"))
        self._refresh_sig_tree()

    # ---- queue polling ------------------------------------------------

    def _poll_queue(self):
        try:
            while True:
                item = self.result_queue.get_nowait()
                kind = item[0]

                if kind == "log":
                    self.append_log(log_line(item[1]))

                elif kind == "progress":
                    _, scanned, threats, errors, skipped = item
                    self.status_var.set(
                        f"Scanning... {scanned} files checked, {threats} threat(s) found, "
                        f"{errors} unreadable, {skipped} skipped (too large)"
                    )

                elif kind == "scan_result":
                    _, path, detail, digest = item
                    self.tree.insert("", "end", iid=path, values=(path, "INFECTED", detail, digest[:16] + "..."))
                    self.append_log(log_line(f"THREAT DETECTED: {path} ({detail})"))

                elif kind == "scan_done":
                    _, scanned, threats, errors, skipped = item
                    self.status_var.set(
                        f"Scan complete: {scanned} files checked, {threats} threat(s) found, "
                        f"{errors} unreadable, {skipped} skipped."
                    )
                    self._scan_done_seen = True

                elif kind == "vt_done":
                    self._vt_done_seen = True

                elif kind == "sig_added":
                    self._refresh_sig_tree()

                elif kind == "vt_manual_result":
                    _, digest, res = item
                    verdict = "MALICIOUS/SUSPICIOUS" if (res["malicious"] or res["suspicious"]) else "Clean"
                    msg = (f"Verdict: {verdict}\n"
                           f"Malicious: {res['malicious']} / Suspicious: {res['suspicious']} "
                           f"out of {res['total_engines']} engines\nSuggested name: {res['suggested_name']}")
                    self.append_log(log_line(f"VirusTotal result for {digest}: {msg}"))
                    if res["malicious"] or res["suspicious"]:
                        if messagebox.askyesno("Threat detected", msg + "\n\nAdd this hash to the local signature database?"):
                            self.sig_db.add(digest, res["suggested_name"], "VirusTotal",
                                             f"{res['malicious']}/{res['total_engines']} engines flagged this hash")
                            self._refresh_sig_tree()
                    else:
                        messagebox.showinfo("VirusTotal result", msg)

                elif kind == "vt_manual_error":
                    messagebox.showerror("VirusTotal check failed", item[1])

        except queue.Empty:
            pass

        if self.scanning and self._scan_done_seen and self._vt_done_seen:
            self._finish_scan_ui()

        self.after(100, self._poll_queue)

    # ---- shutdown -----------------------------------------------------

    def _on_close(self):
        if self.scanning:
            if not messagebox.askyesno("Scan in progress", "A scan is still running. Stop it and exit?"):
                return
            self.stop_event.set()
        self.destroy()


def main():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    try:
        app = App()
        app.mainloop()
    except Exception:
        tb = traceback.format_exc()
        try:
            with open(CRASH_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(f"[{datetime.now().isoformat()}]\n{tb}\n")
        except OSError:
            pass
        try:
            messagebox.showerror("PyGuard AV crashed", f"An unexpected error occurred:\n\n{tb[-800:]}")
        except Exception:
            print(tb, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
