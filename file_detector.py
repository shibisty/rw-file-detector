import sys
import os
import csv
import stat
import time
import threading
import queue
import ctypes
import multiprocessing as mp
from pathlib import Path
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from PySide6.QtCore import Qt, Signal, QObject, QSettings, QTimer
from PySide6.QtWidgets import (
    QApplication,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QPushButton,
    QLineEdit,
    QFileDialog,
    QTableWidget,
    QTableWidgetItem,
    QAbstractItemView,
    QLabel,
    QCheckBox,
    QMessageBox,
    QHeaderView,
)
from PySide6.QtGui import QColor, QKeySequence, QShortcut

# ============================================================
# ETW (Event Tracing for Windows) - optional dependency
# ============================================================
# NOTE: pyetwkit's KernelSession is deliberately NOT used here. In every
# pyetwkit release checked (1.0.0 through 3.2.0) KernelSession.start()
# enables only the process provider, whatever flags were set on the
# session, so it never delivers a single file event - "session is
# running" and "file events are arriving" were two different things.
# The regular EtwSession with the manifest-based
# Microsoft-Windows-Kernel-File provider does deliver them.
EtwSession = None
EtwProvider = None
ETW_AVAILABLE = False
ETW_IMPORT_ERROR = ""

try:
    from pyetwkit._core import EtwProvider, EtwSession
    ETW_AVAILABLE = True
except Exception as _first_error:
    try:
        from pyetwkit import EtwProvider, EtwSession
        ETW_AVAILABLE = True
    except Exception:
        if isinstance(_first_error, ModuleNotFoundError) and _first_error.name == "pyetwkit":
            ETW_IMPORT_ERROR = "pyetwkit is not installed (pip install pyetwkit)"
        else:
            ETW_IMPORT_ERROR = f"pyetwkit failed to load: {_first_error}"
        print(f"Warning: {ETW_IMPORT_ERROR}")

# Microsoft-Windows-Kernel-File. Event ids, keywords and field names
# below are taken from the provider's manifest.
KERNEL_FILE_PROVIDER = "edd08927-9cc4-4e65-b970-c2560fb5c289"

KW_FILENAME = 0x10                 # NameCreate / NameDelete
KW_CREATE = 0x80                   # Create
KW_READ = 0x100                    # Read
KW_WRITE = 0x200                   # Write
KW_DELETE_PATH = 0x400             # DeletePath
KW_RENAME_SETLINK_PATH = 0x800     # RenamePath / SetLinkPath
KW_CREATE_NEW_FILE = 0x1000        # CreateNewFile
KERNEL_FILE_KEYWORDS = (
    KW_FILENAME | KW_CREATE | KW_READ | KW_WRITE
    | KW_DELETE_PATH | KW_RENAME_SETLINK_PATH | KW_CREATE_NEW_FILE
)

EV_NAME_CREATE = 10      # FileKey, FileName
EV_NAME_DELETE = 11      # FileKey, FileName
EV_CREATE = 12           # FileObject, CreateOptions, FileName, ...
EV_READ = 15             # FileObject, FileKey, IOSize, IOFlags, ...  (no path!)
EV_WRITE = 16            # same layout as Read
EV_DELETE_PATH = 26      # FileObject, FileKey, FilePath
EV_RENAME_PATH = 27      # FileObject, FileKey, FilePath (the new name)
EV_SET_LINK_PATH = 28    # same layout
EV_CREATE_NEW_FILE = 30  # same layout as Create

# NtCreateFile dispositions that create or truncate the file. The Create
# event packs the disposition into the top byte of CreateOptions.
_MODIFYING_DISPOSITIONS = (0, 2, 4, 5)   # SUPERSEDE, CREATE, OVERWRITE, OVERWRITE_IF

ETW_SESSION_NAME = "FileDetector-KernelFile"
ETW_CHANNEL_CAPACITY = 100000   # events buffered between the ETW thread and Python
ETW_POLL_MS = 200
ETW_FLUSH_INTERVAL = 1.0        # seconds; READ/WRITE/OPEN are summed up per interval

# Shown in the Process column when nothing could tell who did it
UNKNOWN_PROCESS = "?"


def _pyetwkit_version():
    try:
        from importlib.metadata import version
        return version("pyetwkit")
    except Exception:
        pass
    try:
        import pyetwkit
        return str(getattr(pyetwkit, "__version__", ""))
    except Exception:
        return ""


def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return True   # cannot tell - let starting the session decide


def _query_dos_device(drive):
    """'C:' -> '\\Device\\HarddiskVolume3' ('' if it cannot be resolved)."""
    try:
        buffer = ctypes.create_unicode_buffer(1024)
        length = ctypes.windll.kernel32.QueryDosDeviceW(drive, buffer, 1024)
        return buffer.value if length else ""
    except Exception:
        return ""


def device_prefixes_for(root):
    """How the kernel names the monitored folder.

    Kernel file events carry paths in device form
    (\\Device\\HarddiskVolume3\\Games\\x.dat), not with a drive letter.
    Returns [(device_prefix_lowercase, folder_as_shown_to_the_user)].
    The folder is resolved both as typed and with links followed, so a
    folder reached through a junction is still matched.
    """
    candidates = [os.path.abspath(root)]
    try:
        real = os.path.realpath(root)
        if os.path.normcase(real) != os.path.normcase(candidates[0]):
            candidates.append(real)
    except OSError:
        pass

    result = []
    seen = set()
    for candidate in candidates:
        path = candidate
        for _ in range(4):   # a SUBST drive points at another DOS path
            drive, tail = os.path.splitdrive(path)
            if len(drive) != 2 or drive[1] != ":":
                break        # UNC / network path: not supported
            target = _query_dos_device(drive)
            if not target:
                break
            if target.startswith("\\??\\"):
                path = target[4:].rstrip("\\") + tail
                continue
            prefix = (target + tail).rstrip("\\").lower()
            if prefix not in seen:
                seen.add(prefix)
                result.append((prefix, candidate.rstrip("\\")))
            break
    return result


_thread_api = None


def _thread_pid(tid):
    """Id of the process that owns thread `tid` (None if unknown)."""
    global _thread_api
    try:
        if _thread_api is None:
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenThread.restype = wintypes.HANDLE
            kernel32.GetProcessIdOfThread.argtypes = [wintypes.HANDLE]
            kernel32.GetProcessIdOfThread.restype = wintypes.DWORD
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            _thread_api = kernel32
        kernel32 = _thread_api
        handle = kernel32.OpenThread(0x0800, False, int(tid))   # THREAD_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            return kernel32.GetProcessIdOfThread(handle) or None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def _process_name(pid):
    try:
        return psutil.Process(pid).name()
    except Exception:
        return f"PID {pid}"


def _touch_read(path):
    """Read one byte of `path` through a handle of our own.

    Used for files another process already had open when monitoring
    started - see KernelFileTracker for why this recovers their names.
    """
    try:
        with open(path, "rb", buffering=0) as f:
            f.read(1)
        return True
    except OSError:
        return False


def _own_pids(root_pid):
    """This application's own processes; their file activity is not shown."""
    pids = {os.getpid(), root_pid}
    try:
        for child in psutil.Process(root_pid).children(recursive=True):
            pids.add(child.pid)
    except Exception:
        pass
    return pids


# fields that read better in hex in the debug rows: addresses and bit flags
_HEX_FIELDS = frozenset((
    "Irp", "FileObject", "FileKey", "ExtraInformation",
    "IOFlags", "ExtraFlags", "CreateOptions", "CreateAttributes", "ShareAccess",
))


def _describe_event(event):
    """One-line dump of a raw ETW event for the "ETW debug" rows."""
    try:
        properties = dict(event.properties)
    except Exception:
        properties = {}
    parts = []
    for key, value in list(properties.items())[:10]:
        text = hex(value) if key in _HEX_FIELDS and isinstance(value, int) else str(value)
        if len(text) > 60:
            text = text[:57] + "..."
        parts.append(f"{key}={text}")
    try:
        head = (f"event {event.event_id} v{event.version} "
                f"pid={event.process_id} tid={event.thread_id}")
    except Exception:
        head = "event ?"
    return f"{head} | " + (", ".join(parts) if parts else "(no decoded properties)")


# ============================================================
# Kernel-File events -> per-file activity
# ============================================================
class KernelFileTracker:
    """Turns Microsoft-Windows-Kernel-File events into table rows.

    Why this is not a simple filter: a Read or Write event does not say
    which file it is about. It only carries FileObject (one particular
    open handle) and FileKey (the file itself, shared by every handle
    to it). The path appears in other events:

        Create (12)      FileObject + FileName   - a file is being opened
        NameCreate (10)  FileKey + FileName      - the file system starts
                                                   tracking a file

    So the tracker remembers FileObject -> path for every open inside
    the monitored folder and looks each Read/Write up in that table.

    A file that was opened before monitoring started has no Create
    event to learn from. Its name is still recoverable through FileKey:
    as soon as anyone reads the same file through a handle we do know
    (the worker does a one-byte read itself for files the handle scan
    found already open), that Read event ties the FileKey to the path
    and the older handle's activity resolves through it.

    Individual reads can arrive by the thousand per second, so they are
    summed per (operation, process, file) and handed out by flush().
    """

    IRP_PAGING_IO = 0x2
    MAX_ENTRIES = 200000
    NAME_TTL = 60.0     # seconds a pid -> process name answer is reused
    THREAD_TTL = 15.0   # seconds a thread -> pid answer is reused

    def __init__(self, prefixes, name_of=None, thread_pid=None, clock=None):
        self.prefixes = list(prefixes)   # [(device_prefix_lowercase, dos_root)]
        self._lookup_name = name_of or _process_name
        self._lookup_thread = thread_pid or _thread_pid
        self._clock = clock or time.monotonic

        self.own_pids = set()

        self.file_objects = {}   # FileObject -> [path, FileKey (0 = not seen yet)]
        self.file_keys = {}      # FileKey -> path
        self.activity = {}       # (operation, pid, path) -> [count, bytes, unix time, process name]
        self.hints = {}          # path -> pid of whoever created/truncated/deleted/renamed it

        self._names = {}         # pid -> (name, expires)
        self._threads = {}       # tid -> (pid, expires)
        self._canonical = {}     # path as the opener spelled it -> path as it is on disk

        # statistics for the status line
        self.events = 0
        self.creates = 0
        self.undecoded = 0       # Read/Write events without a FileObject field
        self.paging_skipped = 0
        self.errors = 0
        self.totals = {"OPEN": 0, "READ": 0, "WRITE": 0}

    # ---------------- event handling ----------------

    def handle(self, event):
        event_id = event.event_id
        self.events += 1
        if event_id == EV_READ or event_id == EV_WRITE:
            self._on_io(event, event_id)
        elif event_id == EV_CREATE or event_id == EV_CREATE_NEW_FILE:
            self._on_create(event, event_id)
        elif event_id == EV_NAME_CREATE:
            self._on_name(event, True)
        elif event_id == EV_NAME_DELETE:
            self._on_name(event, False)
        elif event_id in (EV_DELETE_PATH, EV_RENAME_PATH, EV_SET_LINK_PATH):
            self._on_path_change(event, event_id)

    def _on_create(self, event, event_id):
        self.creates += 1
        name = event.get_string("FileName")
        path = self._to_dos(name) if name else None

        file_object = event.get_u64("FileObject")
        if file_object:
            if path is None:
                # the address now belongs to a file outside the folder
                if self.file_objects:
                    self.file_objects.pop(file_object, None)
            else:
                known = self.file_objects.get(file_object)
                if event_id == EV_CREATE or known is None or known[0] != path:
                    # a new handle: its FileKey is learned from its first read/write
                    if len(self.file_objects) >= self.MAX_ENTRIES:
                        self.file_objects.clear()
                    self.file_objects[file_object] = [path, 0]
        if path is None:
            return

        pid = self._pid(event)
        if pid in self.own_pids:
            return

        if event_id == EV_CREATE_NEW_FILE:
            # comes in addition to the Create event, so it is not counted
            # as a second open - it only says who created the file
            self.hints[path] = pid
            return

        self._bump("OPEN", pid, path, 0, event)
        options = event.get_u32("CreateOptions")
        if options is not None and (options >> 24) in _MODIFYING_DISPOSITIONS:
            self.hints[path] = pid

    def _on_io(self, event, event_id):
        file_object = event.get_u64("FileObject")
        if file_object is None:
            # pyetwkit before 3.1.0 decodes only a fixed list of twelve
            # property names; FileObject is not one of them
            self.undecoded += 1
            return

        entry = self.file_objects.get(file_object)
        if entry is not None:
            path = entry[0]
            file_key = event.get_u64("FileKey") or 0
            if file_key and entry[1] != file_key:
                if entry[1] == 0:
                    entry[1] = file_key
                    self._remember_key(file_key, path)
                else:
                    # the FILE_OBJECT address was reused for another file
                    del self.file_objects[file_object]
                    path = self.file_keys.get(file_key)
                    if path is None:
                        return
        else:
            if not self.file_keys:
                return
            file_key = event.get_u64("FileKey")
            path = self.file_keys.get(file_key) if file_key else None
            if path is None:
                return

        pid = self._pid(event)
        if pid in self.own_pids:
            return
        if pid == 4:
            # The System process flushing the cache or reading ahead on
            # somebody else's behalf: the same bytes already appeared (or
            # will appear) as that program's own read/write.
            flags = event.get_u32("IOFlags")
            if flags is not None and flags & self.IRP_PAGING_IO:
                self.paging_skipped += 1
                return

        size = event.get_u32("IOSize") or 0
        self._bump("READ" if event_id == EV_READ else "WRITE", pid, path, size, event)

    def _on_name(self, event, created):
        file_key = event.get_u64("FileKey")
        if not file_key:
            return
        if not created:
            if self.file_keys:
                self.file_keys.pop(file_key, None)
            return
        name = event.get_string("FileName")
        path = self._to_dos(name) if name else None
        if path is None:
            if self.file_keys:
                self.file_keys.pop(file_key, None)
        else:
            self._remember_key(file_key, path)

    def _on_path_change(self, event, event_id):
        name = event.get_string("FilePath")
        new_path = self._to_dos(name) if name else None
        file_object = event.get_u64("FileObject")
        entry = self.file_objects.get(file_object) if file_object else None
        old_path = entry[0] if entry is not None else None

        pid = self._pid(event)
        if pid not in self.own_pids:
            if new_path is not None:
                self.hints[new_path] = pid
            if old_path is not None and old_path != new_path:
                self.hints[old_path] = pid

        if event_id == EV_RENAME_PATH and entry is not None:
            # keep showing the file under its current name
            if new_path is not None:
                entry[0] = new_path
                if entry[1]:
                    self.file_keys[entry[1]] = new_path
            else:
                del self.file_objects[file_object]
                if entry[1]:
                    self.file_keys.pop(entry[1], None)

    # ---------------- helpers ----------------

    def _to_dos(self, device_path):
        """Device-form path -> path inside the monitored folder, else None."""
        lowered = device_path.lower()
        for prefix, dos_root in self.prefixes:
            if lowered.startswith(prefix):
                rest = device_path[len(prefix):]
                if not rest or rest[0] == "\\":
                    return dos_root + rest
        return None

    def _remember_key(self, file_key, path):
        if len(self.file_keys) >= self.MAX_ENTRIES:
            self.file_keys.clear()
        self.file_keys[file_key] = path

    def _pid(self, event):
        """The process an operation belongs to.

        Normally the event header already has it. When the kernel logged
        the event from another thread than the one that issued the I/O,
        the issuing thread's owner is the better answer.
        """
        pid = event.process_id
        tid = event.get_u64("IssuingThreadId")
        if tid is None:
            tid = event.get_u64("ThreadId")   # version 0 of the event layouts
        if tid and (pid in (0, 0xFFFFFFFF) or tid != event.thread_id):
            now = self._clock()
            cached = self._threads.get(tid)
            if cached is not None and cached[1] > now:
                owner = cached[0]
            else:
                owner = self._lookup_thread(tid)
                if len(self._threads) > 20000:
                    self._threads.clear()
                self._threads[tid] = (owner, now + self.THREAD_TTL)
            if owner:
                return owner
        return pid

    def _name(self, pid):
        now = self._clock()
        cached = self._names.get(pid)
        if cached is not None and cached[1] > now:
            return cached[0]
        name = self._lookup_name(pid)
        if len(self._names) > 20000:
            self._names.clear()
        self._names[pid] = (name, now + self.NAME_TTL)
        return name

    def _bump(self, operation, pid, path, size, event):
        self.totals[operation] += 1
        key = (operation, pid, path)
        entry = self.activity.get(key)
        if entry is None:
            # The event's own time, unless it is implausible (events are
            # delivered a second or two late, never hours).
            now = time.time()
            try:
                stamp = event.timestamp_unix
                if not now - 3600 <= stamp <= now + 60:
                    stamp = now
            except Exception:
                stamp = now
            # the name is looked up now rather than at flush time: a
            # short-lived process may be gone a second later
            self.activity[key] = [1, size, stamp, self._name(pid)]
        else:
            entry[0] += 1
            entry[1] += size

    def _on_disk(self, path):
        """Same path, spelled the way the file system has it.

        Programs open files with whatever letter case they like; without
        this the same file would show up under several spellings.
        """
        known = self._canonical.get(path)
        if known is not None:
            return known
        result = path
        try:
            real = os.path.realpath(path)
            if os.path.normcase(real) == os.path.normcase(path):
                result = real
        except (OSError, ValueError):
            pass
        if len(self._canonical) > 50000:
            self._canonical.clear()
        self._canonical[path] = result
        return result

    # ---------------- output ----------------

    def flush(self):
        """Everything gathered since the previous call: (rows, hints).

        rows  - (time, operation, path, process, pid, file size, ops, bytes)
        hints - (path, process, pid): who created/truncated/deleted/renamed
                a file; used to name the process on the watcher's rows.
        """
        hints = [(path, self._name(pid), str(pid)) for path, pid in self.hints.items()]
        self.hints = {}

        activity, self.activity = self.activity, {}
        merged = {}
        for (operation, pid, path), (count, size, stamp, name) in activity.items():
            try:
                info = os.stat(path)
            except (OSError, ValueError):
                info = None
            if info is not None and stat.S_ISDIR(info.st_mode):
                continue   # directory listings are not file activity
            if info is None and operation == "OPEN":
                continue   # the open failed, or the file is already gone

            key = (operation, pid, self._on_disk(path) if info is not None else path)
            entry = merged.get(key)
            if entry is None:
                merged[key] = [count, size, stamp, name, info.st_size if info is not None else ""]
            else:
                entry[0] += count
                entry[1] += size
                entry[2] = min(entry[2], stamp)

        order = {"OPEN": 0, "READ": 1, "WRITE": 2}
        rows = []
        for (operation, pid, path), (count, size, stamp, name, file_size) in sorted(
            merged.items(), key=lambda item: (item[1][2], order[item[0][0]], item[0][2])
        ):
            rows.append((
                time.strftime("%H:%M:%S", time.localtime(stamp)),
                operation,
                path,
                name,
                str(pid),
                str(file_size),
                str(count),
                str(size) if operation != "OPEN" else "",
            ))
        return rows, hints


# ============================================================
# ETW Worker (runs in a separate process)
# ============================================================
def etw_worker(event_queue, root, running_flag, status_queue, debug_flag,
               main_pid=None, etw_ready=None, etw_live=None, preopen_paths=None):
    """Real READ / WRITE / OPEN events with the process that issued them.

    Runs in its own process: the pyetwkit calls hold the GIL while they
    wait, which would freeze the GUI if this were a thread.
    """

    def report(level, text):
        try:
            status_queue.put((level, text), block=False)
        except Exception:
            pass

    def signal_ready():
        # lets the handle scanner start; also called on every failure
        # path so that it never waits for a session that will not come
        if etw_ready is not None:
            try:
                etw_ready.set()
            except Exception:
                pass

    def set_live(value):
        if etw_live is not None:
            try:
                etw_live.value = value
            except Exception:
                pass

    if not ETW_AVAILABLE:
        report("error", f"{ETW_IMPORT_ERROR or 'pyetwkit is not available'} - no READ/WRITE")
        signal_ready()
        return

    if not _is_admin():
        report("error", "not running as administrator - restart the app elevated to get READ/WRITE")
        signal_ready()
        return

    prefixes = device_prefixes_for(root)
    if not prefixes:
        report("error", "cannot map this folder to a kernel device path "
                        "(network or virtual drive?) - no READ/WRITE")
        signal_ready()
        return

    version = _pyetwkit_version() or "?"
    session = None
    try:
        try:
            session = EtwSession.with_config(
                name=ETW_SESSION_NAME, channel_capacity=ETW_CHANNEL_CAPACITY
            )
        except Exception:
            session = EtwSession(ETW_SESSION_NAME)
        provider = EtwProvider(KERNEL_FILE_PROVIDER, "Microsoft-Windows-Kernel-File")
        provider = provider.keywords_any(KERNEL_FILE_KEYWORDS)
        session.add_provider(provider)
        session.start()
    except Exception as e:
        report("error", f"failed to start the ETW session: {e}")
        signal_ready()
        return

    signal_ready()
    report("warn", "session started, waiting for file events...")

    tracker = KernelFileTracker(prefixes)
    root_pid = main_pid or os.getppid()
    tracker.own_pids = _own_pids(root_pid)

    dropped_rows = 0

    def put(item):
        nonlocal dropped_rows
        try:
            event_queue.put(item, block=False)
        except queue.Full:
            dropped_rows += 1
        except Exception:
            pass

    def debug_row(text, event_id=""):
        put((time.strftime("%H:%M:%S"), "DEBUG", text, "ETW-debug", str(event_id), ""))

    debug = bool(debug_flag.value)
    if debug:
        debug_row(f"pyetwkit {version} | keywords 0x{KERNEL_FILE_KEYWORDS:x} | "
                  f"the kernel names this folder: {' or '.join(p for p, _ in prefixes)}")

    seen_debug_ids = set()
    primed = 0
    primed_ok = 0
    last_error = ""
    live = False
    running = True
    started = time.monotonic()
    last_flush = started
    last_status = started
    last_own = started
    next_check = started

    try:
        while running:
            event = session.next_event_timeout(ETW_POLL_MS)
            now = time.monotonic()

            if event is not None:
                if debug:
                    event_id = event.event_id
                    if event_id not in seen_debug_ids:
                        seen_debug_ids.add(event_id)
                        debug_row(_describe_event(event), event_id)
                try:
                    tracker.handle(event)
                except Exception as e:
                    tracker.errors += 1
                    last_error = repr(e)

            # The shared flags are locks underneath; reading them for
            # every single event would cost more than handling the event.
            if now >= next_check:
                next_check = now + 0.2
                running = bool(running_flag.value)
                debug = bool(debug_flag.value)

            if now - last_flush < ETW_FLUSH_INTERVAL:
                continue
            last_flush = now

            if now - last_own >= 5.0:
                last_own = now
                tracker.own_pids = _own_pids(root_pid)

            # Files that were already open when monitoring started: read
            # one byte of each so that their FileKey becomes known.
            if preopen_paths is not None:
                try:
                    total = len(preopen_paths)
                    if total > primed:
                        for path in preopen_paths[primed:min(total, primed + 500)]:
                            primed += 1
                            if _touch_read(path):
                                primed_ok += 1
                except Exception:
                    pass

            try:
                rows, hints = tracker.flush()
            except Exception as e:
                tracker.errors += 1
                last_error = repr(e)
                rows, hints = [], []
            for hint in hints:
                put(("_ACTOR",) + hint)
            for row in rows:
                put(row)

            if not live and tracker.creates:
                live = True
                set_live(True)

            if now - last_status >= 2.0:
                last_status = now
                try:
                    lost = session.stats().events_lost
                except Exception:
                    lost = 0
                totals = tracker.totals
                if tracker.events == 0:
                    if now - started > 6.0:
                        report("warn", "session is running, but no file events have arrived")
                elif tracker.undecoded:
                    report("warn",
                           f"pyetwkit {version} cannot decode read/write events - only OPEN is shown. "
                           "Upgrade: pip install -U pyetwkit (3.1.0 or newer)")
                else:
                    text = (f"active (pyetwkit {version}) - {tracker.events:,} file events - "
                            f"in this folder: {totals['OPEN']:,} opens, {totals['READ']:,} reads, "
                            f"{totals['WRITE']:,} writes")
                    if primed:
                        text += f" - {primed} already-open files probed"
                        if primed_ok < primed:
                            text += f" ({primed - primed_ok} could not be read)"
                    if lost:
                        text += f" - {lost:,} events lost (system too busy)"
                    if dropped_rows:
                        text += f" - {dropped_rows:,} rows dropped"
                    if tracker.errors:
                        text += f" - {tracker.errors} errors ({last_error})"
                    report("ok", text)
    except Exception as e:
        print(f"ETW worker error: {e}")
        report("error", f"stopped due to an error: {e}")
    finally:
        set_live(False)
        try:
            session.stop()
        except Exception:
            pass

# ============================================================
# Open file scanner (a separate PROCESS, not a thread - see why below)
# ============================================================
def open_file_scan_worker(event_queue, snapshot_dict, root, running_flag, interval=1.0,
                          etw_ready=None, etw_live=None, preopen_paths=None):
    """Lists which processes hold files of the monitored folder open.

    What it is for:
      * the first pass finds files that were ALREADY open when monitoring
        started. ETW cannot see those opens (they happened earlier), so
        this is the only way to learn about them. They are shown as OPEN
        rows and handed to the ETW worker (preopen_paths), which uses
        them to recover the names behind those older handles;
      * if ETW is not available (no admin rights, no pyetwkit), it keeps
        scanning and is the only source of OPEN rows and of process
        names for the watcher's rows.

    Once ETW delivers open events itself, the scanner goes idle after
    its first pass: ETW reports every open as it happens, with the exact
    process, while a scan only sees handles that are still open when it
    gets to them.

    IMPORTANT: this runs in a separate PROCESS, not a thread.
    psutil.Process.open_files() has to query every handle of a process,
    and some handles do not answer (a pipe blocked in a synchronous
    read, a file on an unreachable network share). psutil runs those
    queries on a helper thread with a timeout, but in psutil releases
    before 8.0 a timed-out query could deadlock the calling process
    (psutil issue #1967). Inside the GUI process that means a frozen
    window, which is what happened when this was a thread. In its own
    process the worst case is a stuck scanner, which stop() terminates.

    It is also slow in those releases - roughly 0.2 s per process - so a
    full pass over all processes can take tens of seconds. Processes
    started from the monitored folder are therefore scanned first.

    snapshot_dict (a multiprocessing.Manager dict) maps path -> (pid,
    process name) for the files currently held open; DirectoryHandler
    reads it in the main process.
    """
    root_norm = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
    root_prefix = root_norm + os.sep
    skip_pids = {os.getpid(), os.getppid()}

    def inside(path_norm):
        return path_norm == root_norm or path_norm.startswith(root_prefix)

    def etw_is_live():
        try:
            return bool(etw_live.value) if etw_live is not None else False
        except Exception:
            return False

    def scan_first(proc):
        # processes started from the monitored folder are the likeliest
        # to have its files open
        exe = proc.info.get("exe") or ""
        try:
            return 0 if exe and inside(os.path.normcase(exe)) else 1
        except Exception:
            return 1

    # Let the ETW session start first, so that nothing opened between
    # "handles listed" and "ETW listening" falls through the gap.
    if etw_ready is not None:
        try:
            etw_ready.wait(5)
        except Exception:
            pass

    previously_open = set()
    first_pass = True
    idle = False

    while running_flag.value:
        if not first_pass and etw_is_live():
            if not idle:
                idle = True
                try:
                    snapshot_dict.clear()   # would only go stale from here on
                except Exception:
                    pass
            time.sleep(interval)
            continue
        idle = False

        try:
            new_snapshot = {}
            currently_open = set()

            processes = list(psutil.process_iter(["pid", "name", "exe"]))
            processes.sort(key=scan_first)

            for proc in processes:
                if not running_flag.value:
                    break
                pid = proc.info.get("pid")
                if pid in skip_pids:
                    continue
                try:
                    open_files = proc.open_files()
                except Exception:
                    # AccessDenied/NoSuchProcess/ZombieProcess etc. -
                    # expected for most system processes
                    continue

                name = proc.info.get("name") or f"PID {pid}"
                found = []
                for f in open_files:
                    try:
                        path_norm = os.path.normcase(os.path.abspath(f.path))
                    except Exception:
                        continue
                    if not inside(path_norm):
                        continue

                    new_snapshot[path_norm] = (pid, name)
                    currently_open.add(path_norm)

                    if path_norm not in previously_open:
                        found.append(f.path)
                        try:
                            size = os.path.getsize(f.path)
                        except OSError:
                            size = ""
                        try:
                            # "the file is open in this process" - whether
                            # anything is being read is ETW's job to tell
                            event_queue.put((
                                time.strftime("%H:%M:%S"),
                                "OPEN",
                                f.path,
                                name,
                                str(pid),
                                str(size),
                            ), block=False)
                        except queue.Full:
                            pass

                if first_pass and found and preopen_paths is not None:
                    try:
                        preopen_paths.extend(found)
                    except Exception:
                        pass

            try:
                snapshot_dict.clear()
                snapshot_dict.update(new_snapshot)
            except Exception:
                pass

            previously_open = currently_open
            first_pass = False
        except Exception:
            pass

        time.sleep(interval)


# ============================================================
# Queue Reader (reads from a multiprocessing.Queue)
# ============================================================
class QueueReader(threading.Thread):
    def __init__(self, mp_queue, local_queue):
        super().__init__(daemon=True)
        self.mp_queue = mp_queue
        self.local_queue = local_queue
        self.running = True
    
    def run(self):
        while self.running:
            try:
                event = self.mp_queue.get(timeout=0.1)
                try:
                    self.local_queue.put(event, block=False)
                except queue.Full:
                    pass
            except queue.Empty:
                continue
            except Exception:
                break
    
    def stop(self):
        self.running = False

# ============================================================
# Process cache
# ============================================================
class ProcessCache:
    def __init__(self):
        self.cache = {}
        self.lock = threading.Lock()
    
    def get(self, pid):
        with self.lock:
            if pid in self.cache:
                return self.cache[pid]
        try:
            process = psutil.Process(pid)
            name = process.name()
        except Exception:
            name = f"PID {pid}"
        with self.lock:
            self.cache[pid] = name
        return name

# ============================================================
# Directory handler (Watchdog)
# ============================================================
class DirectoryHandler(FileSystemEventHandler):
    """Reports CREATE / MODIFY / DELETE / RENAME.

    The directory-change notifications this is built on say what
    changed but not who changed it. The process is filled in later, in
    FileDetector.attribute(), from what ETW saw; the only guess that
    can be made here is "a process the handle scan found holding the
    file open".
    """

    def __init__(self, event_queue, root, snapshot_dict=None):
        super().__init__()
        self.event_queue = event_queue
        self.root = os.path.normcase(os.path.abspath(root)).rstrip("\\/")
        self.root_prefix = self.root + os.sep
        self.snapshot_dict = snapshot_dict

    def normalize(self, path):
        return os.path.normcase(os.path.abspath(path))

    def emit(self, operation, path):
        norm_path = self.normalize(path)
        if norm_path != self.root and not norm_path.startswith(self.root_prefix):
            return

        pid = ""
        process = UNKNOWN_PROCESS
        if self.snapshot_dict is not None:
            try:
                info = self.snapshot_dict.get(norm_path)
            except Exception:
                info = None
            if info:
                pid, process = str(info[0]), info[1]

        size = ""
        if operation != "DELETE":
            try:
                size = str(os.path.getsize(path))
            except OSError:
                size = ""

        try:
            # the path keeps its real letter case, so the same file reads
            # the same on these rows and on the READ/WRITE rows from ETW
            self.event_queue.put((
                time.strftime("%H:%M:%S"),
                operation,
                os.path.abspath(path),
                process,
                pid,
                size
            ), block=False)
        except queue.Full:
            pass
    
    def on_created(self, event):
        if not event.is_directory:
            self.emit("CREATE", event.src_path)
    
    def on_deleted(self, event):
        if not event.is_directory:
            self.emit("DELETE", event.src_path)
    
    def on_modified(self, event):
        if not event.is_directory:
            self.emit("MODIFY", event.src_path)
    
    def on_moved(self, event):
        if not event.is_directory:
            self.emit("RENAME", event.dest_path)

# ============================================================
# GUI
# ============================================================
class FileDetector(QWidget):
    MAX_ROWS = 2000  # Reduced for performance
    BATCH_INTERVAL = 1000  # Increased to 1 second
    BATCH_LIMIT = 500  # rows taken from the queue per timer tick

    COLUMNS = ["Time", "Operation", "File", "Process", "PID", "Size", "Ops", "Bytes"]
    WATCHER_OPERATIONS = ("MODIFY", "CREATE", "DELETE", "RENAME")

    # Naming the process on the watcher's rows (see attribute())
    HINT_TTL = 5.0     # seconds an "ETW saw this process touch the file" hint is trusted
    DEFER_MAX = 2.5    # seconds a watcher row may wait for such a hint to arrive

    def __init__(self):
        super().__init__()
        self.setWindowTitle("Windows File Detector")
        self.resize(1200, 700)

        self.local_queue = queue.Queue(maxsize=20000)

        self.mp_manager = mp.Manager()
        self.open_files_snapshot = self.mp_manager.dict()
        # files that were already open when monitoring started: found by
        # the handle scanner, consumed by the ETW worker
        self.preopen_paths = self.mp_manager.list()

        # ETW (READ/WRITE/OPEN with the process that did it)
        self.mp_queue = mp.Queue(maxsize=20000)
        self.queue_reader = None
        self.etw_process = None
        self.etw_status_queue = mp.Queue(maxsize=50)
        self.etw_debug_flag = mp.Value('b', True)
        self.running_flag = mp.Value('b', False)
        self.etw_ready = mp.Event()              # session started (or gave up)
        self.etw_live = mp.Value('b', False)     # file events are really arriving

        # Open file scanner (finds files already open at start; fallback
        # when ETW is unavailable. Runs as a separate process - see the
        # comment on open_file_scan_worker for why)
        self.file_scan_queue = mp.Queue(maxsize=10000)
        self.file_scan_queue_reader = None
        self.file_scan_process = None
        self.file_scan_running_flag = mp.Value('b', False)

        self.observer = None
        self.root = ""

        self.operation_colors = {
            "READ": QColor("#00FFFF"),
            "WRITE": QColor("#FF6347"),
            "OPEN": QColor("#B0C4DE"),
            "MODIFY": QColor("#FF00FF"),
            "CREATE": QColor("#00FF00"),
            "DELETE": QColor("#FF4444"),
            "RENAME": QColor("#FFFF00"),
            "DEBUG": QColor("#888888"),
        }

        # state of attribute()
        self.clock = time.monotonic
        self.strong_hints = {}    # normalized path -> (process, pid, time): wrote/created/deleted it
        self.weak_hints = {}      # normalized path -> (process, pid, time): opened it
        self.deferred = []        # [(deadline, row)] watcher rows waiting for a hint
        self.etw_rows_seen = False

        self.settings = QSettings("FileDetector", "FileDetector")
        
        self.build_ui()
        self.load_last_folder()
        
        self.batch_timer = QTimer()
        self.batch_timer.timeout.connect(self.drain_queue)

        self.etw_status_timer = QTimer()
        self.etw_status_timer.timeout.connect(self.poll_etw_status)
        self.etw_status_timer.start(300)

    def build_ui(self):
        layout = QVBoxLayout(self)
        
        # Folder
        folder_layout = QHBoxLayout()
        self.folder_edit = QLineEdit()
        self.folder_edit.setPlaceholderText(
            "C:\\Program Files (x86)\\Steam\\steamapps\\common\\FEAROnline"
        )
        browse = QPushButton("Browse...")
        browse.clicked.connect(self.select_folder)
        folder_layout.addWidget(self.folder_edit)
        folder_layout.addWidget(browse)
        layout.addLayout(folder_layout)
        
        # Controls
        controls = QHBoxLayout()
        self.start_button = QPushButton("Start")
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.clear_button = QPushButton("Clear")
        self.copy_button = QPushButton("Copy")
        self.export_button = QPushButton("Export CSV")

        def checkbox_style(color):
            return f"""
                QCheckBox {{
                    color: {color};
                    font-weight: bold;
                    font-size: 13px;
                    spacing: 8px;
                }}
                QCheckBox::indicator {{
                    width: 20px;
                    height: 20px;
                    border: 2px solid {color};
                    border-radius: 4px;
                    background-color: transparent;
                }}
                QCheckBox::indicator:hover {{
                    border-color: white;
                }}
                QCheckBox::indicator:checked {{
                    background-color: {color};
                    image: none;
                }}
            """

        self.read_checkbox = QCheckBox(" READ")
        self.read_checkbox.setChecked(True)
        self.read_checkbox.setStyleSheet(checkbox_style("#00BFFF"))
        self.read_checkbox.setToolTip(
            "A process really read bytes from the file (ETW).\n"
            "One row per process and file per second: Ops = number of\n"
            "read calls, Bytes = bytes requested."
        )

        self.write_checkbox = QCheckBox(" WRITE")
        self.write_checkbox.setChecked(True)
        self.write_checkbox.setStyleSheet(checkbox_style("#FF4500"))
        self.write_checkbox.setToolTip(
            "A process really wrote bytes to the file (ETW)."
        )

        self.open_checkbox = QCheckBox(" OPEN")
        self.open_checkbox.setChecked(True)
        self.open_checkbox.setStyleSheet(checkbox_style("#B0C4DE"))
        self.open_checkbox.setToolTip(
            "A process opened the file, or holds it open.\n"
            "With a number in Ops: open calls seen by ETW in that second.\n"
            "With Ops empty: found by the handle scan (the file was already\n"
            "open when monitoring started, or ETW is not available)."
        )

        self.modify_checkbox = QCheckBox(" MODIFY")
        self.modify_checkbox.setChecked(True)
        self.modify_checkbox.setStyleSheet(checkbox_style("#DA70D6"))
        self.modify_checkbox.setToolTip(
            "CREATE / MODIFY / DELETE / RENAME reported by the folder watcher."
        )

        self.etw_debug_checkbox = QCheckBox(" ETW debug")
        self.etw_debug_checkbox.setChecked(True)
        self.etw_debug_checkbox.setStyleSheet(checkbox_style("#AAAAAA"))
        self.etw_debug_checkbox.setToolTip(
            "Adds a few grey DEBUG rows: how the kernel names the folder and\n"
            "one raw sample of each kind of ETW event received. Useful when\n"
            "READ/WRITE rows do not show up; otherwise it can be switched off."
        )
        self.etw_debug_checkbox.toggled.connect(
            lambda checked: setattr(self.etw_debug_flag, "value", checked)
        )
        
        self.start_button.clicked.connect(self.start)
        self.stop_button.clicked.connect(self.stop)
        self.clear_button.clicked.connect(self.clear)
        self.copy_button.clicked.connect(self.copy_selected_rows)
        self.export_button.clicked.connect(self.export_csv)

        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)
        controls.addWidget(self.clear_button)
        controls.addWidget(self.copy_button)
        controls.addWidget(self.export_button)
        controls.addSpacing(20)
        controls.addWidget(self.read_checkbox)
        controls.addWidget(self.write_checkbox)
        controls.addWidget(self.open_checkbox)
        controls.addWidget(self.modify_checkbox)
        controls.addSpacing(12)
        controls.addWidget(self.etw_debug_checkbox)
        controls.addStretch()
        layout.addLayout(controls)
        
        # Search
        search_layout = QHBoxLayout()
        search_label = QLabel("Search:")
        search_label.setStyleSheet("font-weight: bold; color: #87CEEB;")
        
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter by any field...")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self.apply_search)
        
        self.search_count = QLabel("0 / 0")
        self.search_count.setStyleSheet("color: #87CEEB; font-weight: bold; min-width: 80px;")
        
        clear_search_btn = QPushButton("Clear search")
        clear_search_btn.clicked.connect(lambda: self.search_edit.clear())
        
        search_layout.addWidget(search_label)
        search_layout.addWidget(self.search_edit, 1)
        search_layout.addWidget(self.search_count)
        search_layout.addWidget(clear_search_btn)
        layout.addLayout(search_layout)
        
        # Status
        self.status = QLabel("Stopped")
        layout.addWidget(self.status)

        self.etw_status = QLabel("ETW: not running")
        self.etw_status.setStyleSheet("color: #AAAAAA;")
        self.etw_status.setWordWrap(True)   # it can be a long sentence
        layout.addWidget(self.etw_status)
        
        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(self.COLUMNS)
        tips = {
            "Size": "Size of the file, in bytes",
            "Ops": "READ / WRITE / OPEN: number of calls summed up in this row",
            "Bytes": "READ / WRITE: bytes requested by those calls",
        }
        for column, title in enumerate(self.COLUMNS):
            if title in tips:
                self.table.horizontalHeaderItem(column).setToolTip(tips[title])

        header = self.table.horizontalHeader()
        for column, title in enumerate(self.COLUMNS):
            header.setSectionResizeMode(
                column,
                QHeaderView.Stretch if title == "File" else QHeaderView.ResizeToContents,
            )
        
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        QShortcut(QKeySequence.Copy, self.table, activated=self.copy_selected_rows)

        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet("""
            QTableWidget {
                color: white;
                gridline-color: #444444;
                font-size: 11px;
            }
            QTableWidget::item {
                padding: 2px;
            }
            QHeaderView::section {
                background-color: #2b2b2b;
                color: white;
                padding: 4px;
                border: 1px solid #444444;
                font-weight: bold;
            }
        """)
        layout.addWidget(self.table)

    def poll_etw_status(self):
        """Shows the latest status message from the ETW process, so there
        is no need to guess whether ETW is actually working."""
        latest = None
        try:
            while True:
                latest = self.etw_status_queue.get_nowait()
        except queue.Empty:
            pass
        except Exception:
            pass

        if latest is None or not self.batch_timer.isActive():
            return   # nothing new, or a late message after Stop

        if isinstance(latest, tuple):
            level, text = latest
        else:
            level, text = "warn", str(latest)
        color = {"ok": "#00FF00", "warn": "#FFA500", "error": "#FF6347"}.get(level, "#FFA500")
        self.etw_status.setText(f"ETW: {text}")
        self.etw_status.setStyleSheet(f"color: {color}; font-weight: bold;")

    def drain_queue(self):
        """Pulls queued events out in batches."""
        batch = []
        try:
            while len(batch) < self.BATCH_LIMIT:
                batch.append(self.local_queue.get_nowait())
        except queue.Empty:
            pass

        rows = self.attribute(batch)
        if rows:
            self.process_batch(rows)

    def _hint_for(self, row, now):
        """The row with Process/PID taken from a fresh ETW hint, or None."""
        key = os.path.normcase(row[2])
        for hints in (self.strong_hints, self.weak_hints):
            hint = hints.get(key)
            if hint is not None and now - hint[2] <= self.HINT_TTL:
                return row[:3] + (hint[0], hint[1]) + row[5:]
        return None

    def attribute(self, batch, force=False):
        """Names the process on the watcher's rows; returns the rows to show.

        The folder watcher knows that a file changed but not who changed
        it. ETW knows who wrote, created, deleted, renamed or opened it,
        but reports about a second later. So a CREATE / MODIFY / DELETE /
        RENAME row is held back for up to DEFER_MAX seconds until ETW's
        account of the same file arrives, and then gets its process:

          * first choice - the process ETW saw writing, creating,
            truncating, deleting or renaming that file;
          * otherwise - the process that last opened it (a MODIFY with no
            write behind it is a change of timestamps or attributes, and
            that takes an open);
          * otherwise - whatever DirectoryHandler put there.

        Rows are only held back while ETW is delivering; without it they
        pass straight through. force=True releases everything (on Stop).
        """
        now = self.clock()
        width = len(self.COLUMNS)

        rows = []
        for event in batch:
            if event[0] == "_ACTOR":
                # internal message from the ETW worker, not a table row
                _, path, process, pid = event
                self.strong_hints[os.path.normcase(path)] = (process, pid, now)
                self.etw_rows_seen = True
                continue

            row = tuple(event) + ("",) * (width - len(event))
            operation = row[1]
            if row[6] and operation in ("READ", "WRITE", "OPEN"):
                # rows counted by ETW (the handle scan leaves Ops empty)
                self.etw_rows_seen = True
                if operation == "WRITE":
                    self.strong_hints[os.path.normcase(row[2])] = (row[3], row[4], now)
                elif operation == "OPEN":
                    self.weak_hints[os.path.normcase(row[2])] = (row[3], row[4], now)
            rows.append(row)

        ready = []
        waiting = []
        for deadline, row in self.deferred:
            named = self._hint_for(row, now)
            if named is not None:
                ready.append(named)
            elif force or now >= deadline:
                ready.append(row)
            else:
                waiting.append((deadline, row))
        self.deferred = waiting

        for row in rows:
            if row[1] in self.WATCHER_OPERATIONS:
                named = self._hint_for(row, now)
                if named is not None:
                    row = named
                elif self.etw_rows_seen and not force:
                    self.deferred.append((now + self.DEFER_MAX, row))
                    continue
            ready.append(row)

        for hints in (self.strong_hints, self.weak_hints):
            if len(hints) > 5000:
                for key in [k for k, hint in hints.items() if now - hint[2] > self.HINT_TTL]:
                    del hints[key]

        return ready

    def process_batch(self, batch):
        """Adds a batch of rows to the table."""
        if not batch:
            return
        
        self.table.setUpdatesEnabled(False)
        
        try:
            show_read = self.read_checkbox.isChecked()
            show_write = self.write_checkbox.isChecked()
            show_open = self.open_checkbox.isChecked()
            show_modify = self.modify_checkbox.isChecked()
            width = len(self.COLUMNS)

            for event in batch:
                values = tuple(event) + ("",) * (width - len(event))
                operation = values[1]
                if operation == "READ" and not show_read:
                    continue
                if operation == "WRITE" and not show_write:
                    continue
                if operation == "OPEN" and not show_open:
                    continue
                if operation in self.WATCHER_OPERATIONS and not show_modify:
                    continue
                # DEBUG rows are never filtered by the checkboxes - they are ETW diagnostics
                
                if self.table.rowCount() >= self.MAX_ROWS:
                    self.table.removeRow(0)
                
                row = self.table.rowCount()
                self.table.insertRow(row)

                color = self.operation_colors.get(operation)
                for column, value in enumerate(values[:width]):
                    item = QTableWidgetItem(str(value))
                    if color is not None:
                        item.setForeground(color)
                    self.table.setItem(row, column, item)
            
        finally:
            self.table.setUpdatesEnabled(True)

        # Re-apply the current search filter so newly added rows are also
        # shown/hidden according to the query, and the counter reflects
        # the actual number of matches instead of the total row count.
        self.apply_search()

    def apply_search(self):
        """Filters table rows by the search query."""
        query = self.search_edit.text().strip().lower()
        total = self.table.rowCount()
        visible = 0
        
        if not query:
            for row in range(total):
                self.table.setRowHidden(row, False)
            self.search_count.setText(f"{total} / {total}")
            return
        
        for row in range(total):
            match = False
            for col in range(self.table.columnCount()):
                item = self.table.item(row, col)
                if item and query in item.text().lower():
                    match = True
                    break
            
            self.table.setRowHidden(row, not match)
            if match:
                visible += 1
        
        self.search_count.setText(f"{visible} / {total}")

    def _table_headers(self):
        return [
            self.table.horizontalHeaderItem(c).text()
            for c in range(self.table.columnCount())
        ]

    def _row_values(self, row):
        values = []
        for col in range(self.table.columnCount()):
            item = self.table.item(row, col)
            values.append(item.text() if item else "")
        return values

    def copy_selected_rows(self):
        """Copies the selected rows to the clipboard (TSV, with a header)."""
        rows = sorted({idx.row() for idx in self.table.selectedIndexes()})
        if not rows:
            self.status.setText("Nothing selected to copy")
            return

        lines = ["\t".join(self._table_headers())]
        for row in rows:
            lines.append("\t".join(self._row_values(row)))

        QApplication.clipboard().setText("\n".join(lines))
        self.status.setText(f"Copied {len(rows)} row(s) to clipboard")

    def export_csv(self):
        """Exports the selected rows, or all visible rows if nothing is
        selected, to a CSV file."""
        path, _ = QFileDialog.getSaveFileName(
            self, "Export to CSV", "file_events.csv", "CSV Files (*.csv)"
        )
        if not path:
            return

        rows = sorted({idx.row() for idx in self.table.selectedIndexes()})
        if not rows:
            rows = [r for r in range(self.table.rowCount()) if not self.table.isRowHidden(r)]

        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(self._table_headers())
                for row in rows:
                    writer.writerow(self._row_values(row))
            self.status.setText(f"Exported {len(rows)} row(s) to {path}")
        except OSError as e:
            QMessageBox.warning(self, "Export error", str(e))

    def load_last_folder(self):
        last_folder = self.settings.value("last_folder", "")
        if last_folder and os.path.isdir(last_folder):
            self.folder_edit.setText(last_folder)
        else:
            self.folder_edit.setText(str(Path.home()))

    def save_last_folder(self, folder):
        self.settings.setValue("last_folder", folder)

    def select_folder(self):
        current = self.folder_edit.text().strip()
        if not current or not os.path.isdir(current):
            current = self.settings.value("last_folder", "")
        if not current or not os.path.isdir(current):
            current = str(Path.home())
        
        folder = QFileDialog.getExistingDirectory(
            self, "Select folder", current
        )
        if folder:
            self.folder_edit.setText(folder)
            self.save_last_folder(folder)

    def start(self):
        folder = self.folder_edit.text().strip()
        if not folder:
            QMessageBox.warning(self, "Error", "Select a folder.")
            return
        
        folder = os.path.abspath(folder)
        if not os.path.isdir(folder):
            QMessageBox.warning(self, "Error", "Folder does not exist.")
            return
        
        self.save_last_folder(folder)
        self.root = folder

        self._drain_queues()
        self._reset_run_state()

        self.table.setRowCount(0)
        self.search_count.setText("0 / 0")

        # ETW in a separate process. It is started first: the handle
        # scanner waits for the session, so that nothing opened between
        # "handles listed" and "ETW listening" falls through the gap.
        self.etw_status.setText("ETW: starting...")
        self.etw_status.setStyleSheet("color: #AAAAAA;")
        self.running_flag.value = True
        self.etw_process = mp.Process(
            target=etw_worker,
            args=(self.mp_queue, folder, self.running_flag, self.etw_status_queue, self.etw_debug_flag),
            kwargs={
                "main_pid": os.getpid(),
                "etw_ready": self.etw_ready,
                "etw_live": self.etw_live,
                "preopen_paths": self.preopen_paths,
            },
            daemon=True
        )
        self.etw_process.start()

        # Queue reader
        self.queue_reader = QueueReader(self.mp_queue, self.local_queue)
        self.queue_reader.start()

        # Open-handle scanner - a separate PROCESS (see the comment on
        # open_file_scan_worker). Finds the files that are already open
        # right now; keeps scanning only if ETW turns out to be unavailable.
        self.file_scan_running_flag.value = True
        self.file_scan_process = mp.Process(
            target=open_file_scan_worker,
            args=(self.file_scan_queue, self.open_files_snapshot, folder, self.file_scan_running_flag),
            kwargs={
                "etw_ready": self.etw_ready,
                "etw_live": self.etw_live,
                "preopen_paths": self.preopen_paths,
            },
            daemon=True,
        )
        self.file_scan_process.start()

        self.file_scan_queue_reader = QueueReader(self.file_scan_queue, self.local_queue)
        self.file_scan_queue_reader.start()

        # Directory watcher
        handler = DirectoryHandler(self.local_queue, folder, snapshot_dict=self.open_files_snapshot)
        self.observer = Observer()
        self.observer.schedule(handler, folder, recursive=True)
        self.observer.daemon = True
        self.observer.start()

        # Start the batch timer
        self.batch_timer.start(self.BATCH_INTERVAL)
        
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.status.setText(f"Monitoring: {folder}")
        self.status.setStyleSheet("color: #00FF00; font-weight: bold;")

    def _reset_run_state(self):
        """Forgets everything that belongs to one Start..Stop run."""
        self.strong_hints.clear()
        self.weak_hints.clear()
        self.deferred = []
        self.etw_rows_seen = False
        self.etw_ready.clear()
        self.etw_live.value = False
        try:
            del self.preopen_paths[:]
            self.open_files_snapshot.clear()
        except Exception:
            pass
        try:
            while True:
                self.etw_status_queue.get_nowait()
        except Exception:
            pass

    def stop(self):
        was_running = self.batch_timer.isActive()
        self.batch_timer.stop()

        if was_running:
            # show what was still being held back for a process name
            rows = self.attribute([], force=True)
            if rows:
                self.process_batch(rows)

        # Stop the ETW process. It gets a little longer than the others:
        # if it has to be terminated it cannot close its ETW session, and
        # the session would then stay behind in the system until the next
        # Start (which removes a leftover session of the same name).
        self.running_flag.value = False
        if self.etw_process:
            self.etw_process.join(timeout=5)
            if self.etw_process.is_alive():
                self.etw_process.terminate()
            self.etw_process = None
        
        # Stop the queue reader
        if self.queue_reader:
            self.queue_reader.stop()
            self.queue_reader = None
        
        # Stop the Observer
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=1)
            self.observer = None

        # Stop the open-file scanner process
        self.file_scan_running_flag.value = False
        if self.file_scan_process:
            self.file_scan_process.join(timeout=2)
            if self.file_scan_process.is_alive():
                self.file_scan_process.terminate()
            self.file_scan_process = None

        if self.file_scan_queue_reader:
            self.file_scan_queue_reader.stop()
            self.file_scan_queue_reader = None

        self._drain_queues()
        self._reset_run_state()

        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.status.setText("Stopped")
        self.status.setStyleSheet("color: white; font-weight: bold;")
        self.etw_status.setText("ETW: not running")
        self.etw_status.setStyleSheet("color: #AAAAAA;")

    def _drain_queues(self):
        """Fully empties local_queue/mp_queue/file_scan_queue.

        QueueReader runs in a separate thread and continuously moves
        events from mp_queue (and file_scan_queue) into local_queue. If
        we only swept through the queues once, it could sneak one more
        event across between the sweeps - and that event would "survive"
        a Clear. So we repeat the sweep until all queues come up empty.
        """
        for _ in range(5):
            drained = False
            for q in (self.local_queue, self.mp_queue, self.file_scan_queue):
                while not q.empty():
                    try:
                        q.get_nowait()
                        drained = True
                    except queue.Empty:
                        break
            if not drained:
                break
            time.sleep(0.05)

    def clear(self):
        """Clears the table and the event queues."""
        was_running = self.batch_timer.isActive()
        if was_running:
            # Stop the timer so drain_queue can't fire mid-clear and
            # "resurrect" rows we just removed.
            self.batch_timer.stop()

        self.table.setRowCount(0)
        self._drain_queues()
        self.deferred = []
        self.search_count.setText("0 / 0")

        if was_running:
            self.batch_timer.start(self.BATCH_INTERVAL)

        self.status.setText("Table cleared")
        QTimer.singleShot(1000, self._restore_status)

    def _restore_status(self):
        if self.batch_timer.isActive():
            self.status.setText(f"Monitoring: {self.root}")
        else:
            self.status.setText("Stopped")

    def closeEvent(self, event):
        self.stop()
        event.accept()
        QTimer.singleShot(100, lambda: os._exit(0))

# ============================================================
# Main
# ============================================================
def main():
    if os.name != "nt":
        print("This program works only on Windows.")
        return
    
    import signal
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    
    # Required for multiprocessing on Windows
    mp.freeze_support()
    
    app = QApplication(sys.argv)
    window = FileDetector()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
