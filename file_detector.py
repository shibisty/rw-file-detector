import sys
import os
import csv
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

# ETW imports
KernelFlags = None
KernelSession = None
ETW_AVAILABLE = False

try:
    from pyetwkit._core import KernelFlags, KernelSession
    ETW_AVAILABLE = True
except ImportError:
    try:
        from pyetwkit import KernelFlags, KernelSession
        ETW_AVAILABLE = True
    except ImportError:
        try:
            from pyetwkit._core import KernelSession
            from pyetwkit.flags import KernelFlags
            ETW_AVAILABLE = True
        except ImportError:
            print("Warning: pyetwkit not installed.")

# ============================================================
# ETW Worker (runs in a separate process)
# ============================================================
def etw_worker(event_queue, root, running_flag, status_queue, debug_flag):
    """ETW monitor running in a separate process."""
    if not ETW_AVAILABLE:
        try:
            status_queue.put("pyetwkit is not installed - READ/WRITE via ETW is unavailable", block=False)
        except Exception:
            pass
        return

    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():
            try:
                status_queue.put(
                    "not running as administrator - restart the app as admin, "
                    "otherwise READ/WRITE via ETW will not work",
                    block=False,
                )
            except Exception:
                pass
            return
    except Exception:
        pass
    
    process_cache = {}
    
    def get_process_name(pid):
        if pid in process_cache:
            return process_cache[pid]
        try:
            name = psutil.Process(pid).name()
        except Exception:
            name = f"PID {pid}"
        process_cache[pid] = name
        return name
    
    def normalize(path):
        if not path:
            return ""
        return os.path.normcase(os.path.abspath(path))
    
    def is_inside(path):
        path = normalize(path)
        if not path:
            return False
        try:
            return os.path.commonpath([path, root]) == root
        except ValueError:
            return False
    
    def convert_device_path(path):
        if not path.startswith("\\Device\\"):
            return path
        QueryDosDeviceW = ctypes.windll.kernel32.QueryDosDeviceW
        buffer_size = 32768
        for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            buffer = ctypes.create_unicode_buffer(buffer_size)
            result = QueryDosDeviceW(f"{drive}:", buffer, buffer_size)
            if result == 0:
                continue
            device = buffer.value
            if path.lower().startswith(device.lower()):
                return drive + ":" + path[len(device):]
        return path
    
    # IMPORTANT: the exact numeric event_id/opcode for Read/Write in the
    # Kernel-File provider depends on the specific pyetwkit build and is
    # not consistently documented across versions. The previous values
    # (67/68) were a guess and apparently didn't match reality - which is
    # why READ/WRITE were almost never recognized and events were dropped
    # entirely (see "continue" further down).
    #
    # To find the right values for your build: enable the "ETW debug"
    # checkbox in the GUI and read/write a file in the monitored folder.
    # Rows with the DEBUG operation will appear in the table, showing the
    # real event_id/opcode/properties of each event - fill in the values
    # you see into READ_EVENT_IDS / WRITE_EVENT_IDS below.
    READ_EVENT_IDS = {67}
    WRITE_EVENT_IDS = {68}
    seen_unknown_ids = set()

    def format_debug(event_id, data, properties):
        opcode = data.get("opcode") if isinstance(data, dict) else None
        top_level = [k for k in data.keys() if k != "properties"] if isinstance(data, dict) else []
        sample = []
        for key, value in list(properties.items())[:6]:
            sval = str(value)
            if len(sval) > 40:
                sval = sval[:40] + "…"
            sample.append(f"{key}={sval}")
        return f"id={event_id} opcode={opcode} top={top_level} props=[{', '.join(sample)}]", opcode

    def detect_operation(event_id, properties, data):
        opcode = data.get("opcode") if isinstance(data, dict) else None

        if event_id in READ_EVENT_IDS or opcode in READ_EVENT_IDS:
            return "READ"
        if event_id in WRITE_EVENT_IDS or opcode in WRITE_EVENT_IDS:
            return "WRITE"

        # human-readable fields that some pyetwkit builds put directly
        # into data (rather than into properties)
        for key in ("opcode_name", "task_name", "event_name", "name"):
            value = data.get(key) if isinstance(data, dict) else None
            if isinstance(value, str):
                low = value.lower()
                if "read" in low:
                    return "READ"
                if "write" in low:
                    return "WRITE"

        # event properties, but WITHOUT the file path itself - otherwise a
        # file like "C:\Users\me\Writings\note.txt" would be falsely
        # classified as WRITE just because of its name
        skip_keys = {"filename", "filepath", "name", "file"}
        for key, value in properties.items():
            if key.lower() in skip_keys:
                continue
            if isinstance(value, (str, int)):
                low = str(value).lower()
                if "read" in low:
                    return "READ"
                if "write" in low:
                    return "WRITE"

        return ""
    
    try:
        session_created = False
        
        if not session_created:
            try:
                session = KernelSession("PROCESS,FILE")
                session_created = True
            except Exception:
                try:
                    if KernelFlags is not None:
                        try:
                            flags = KernelFlags()
                            if hasattr(flags, 'with_process'):
                                flags = flags.with_process()
                            if hasattr(flags, 'with_file'):
                                flags = flags.with_file()
                            session = KernelSession(flags)
                        except TypeError:
                            flags = KernelFlags(0x0011)
                            session = KernelSession(flags)
                        session_created = True
                except Exception:
                    try:
                        session = KernelSession()
                        session_created = True
                    except Exception:
                        pass
        
        if not session_created:
            try:
                status_queue.put(
                    "failed to create ETW session (see console/log) - "
                    "READ/WRITE and precise PID for MODIFY will be unavailable",
                    block=False,
                )
            except Exception:
                pass
            return
        
        session.start()
        try:
            status_queue.put("active - READ/WRITE are tracked via ETW", block=False)
        except Exception:
            pass
        
        try:
            while running_flag.value:
                event = session.next_event_timeout(500)
                if event is None:
                    continue
                
                data = event.to_dict()
                properties = data.get("properties", {})
                event_id = data.get("event_id")

                # Diagnostics - BEFORE filtering on a textual path.
                # Reason: raw ETW File I/O Read/Write events often carry
                # not the path itself but a pointer to the file object
                # (FileObject/FileKey), with the actual path delivered
                # once in a separate event when the file is opened. If
                # diagnostics ran after the "path is str" filter, such
                # events would be dropped before ever reaching it - which
                # is exactly why no DEBUG rows showed up even while
                # "ETW: active".
                if debug_flag.value and event_id not in seen_unknown_ids:
                    seen_unknown_ids.add(event_id)
                    has_path = isinstance(
                        properties.get("FileName") or properties.get("FilePath")
                        or properties.get("Name") or properties.get("File"),
                        str,
                    )
                    debug_text, opcode = format_debug(event_id, data, properties)
                    debug_text = f"[path={'yes' if has_path else 'NO'}] {debug_text}"
                    try:
                        event_queue.put((
                            time.strftime("%H:%M:%S"),
                            "DEBUG",
                            debug_text,
                            "ETW-debug",
                            str(event_id),
                            str(opcode if opcode is not None else ""),
                        ), block=False)
                    except queue.Full:
                        pass

                path = (
                    properties.get("FileName")
                    or properties.get("FilePath")
                    or properties.get("Name")
                    or properties.get("File")
                )
                
                if not path or not isinstance(path, str):
                    continue
                
                path = convert_device_path(path)
                
                if not is_inside(path):
                    continue
                
                pid = (
                    properties.get("ProcessId")
                    or properties.get("PID")
                    or properties.get("ClientId")
                )
                if isinstance(pid, dict):
                    pid = pid.get("ProcessId")
                
                process = get_process_name(pid)
                operation = detect_operation(event_id, properties, data)
                
                if operation not in ("READ", "WRITE"):
                    continue
                
                size = (
                    properties.get("IoSize")
                    or properties.get("TransferSize")
                    or properties.get("Size")
                    or ""
                )
                
                try:
                    event_queue.put((
                        time.strftime("%H:%M:%S"),
                        operation,
                        path,
                        process,
                        str(pid or ""),
                        str(size)
                    ), block=False)
                except queue.Full:
                    pass
        finally:
            try:
                session.stop()
            except:
                pass
    
    except Exception as e:
        print(f"ETW worker error: {e}")
        try:
            status_queue.put(f"stopped due to an error: {e}", block=False)
        except Exception:
            pass

# ============================================================
# Open file scanner (a separate PROCESS, not a thread - see why below)
# ============================================================
def open_file_scan_worker(event_queue, snapshot_dict, root, running_flag, interval=1.0):
    """Periodically scans the open file handles of every process.

    IMPORTANT: this runs in a separate PROCESS, not a thread. Reason:
    on Windows, psutil.Process.open_files() uses the undocumented
    NtQueryObject call for each handle, and this is a known issue in
    psutil itself (see giampaolo/psutil issue #597) - on certain
    handles (e.g. named pipes with pending I/O) the call can block
    FOREVER without releasing the GIL. If this ran in a thread inside
    the GUI process, the entire Qt event loop would freeze along with
    it - which is exactly what happened in the previous version. In a
    separate process, such a hang only affects that process: the GUI
    keeps running, and the stuck process can simply be killed on a
    timeout when monitoring stops.

    Results are published into snapshot_dict (a multiprocessing.Manager
    dict) rather than kept locally - it's read by DirectoryHandler in
    the main process to fill in PID/process name for Watchdog events.
    """
    root_norm = os.path.normcase(os.path.abspath(root))
    self_pid = os.getpid()
    previously_open = set()

    while running_flag.value:
        try:
            new_snapshot = {}
            currently_open = set()

            for proc in psutil.process_iter(["pid", "name"]):
                pid = proc.info.get("pid")
                if pid == self_pid:
                    continue
                try:
                    open_files = proc.open_files()
                except Exception:
                    # AccessDenied/NoSuchProcess/ZombieProcess etc. -
                    # expected for most system processes
                    continue

                name = proc.info.get("name") or f"PID {pid}"
                for f in open_files:
                    try:
                        path_norm = os.path.normcase(os.path.abspath(f.path))
                    except Exception:
                        continue
                    if not path_norm.startswith(root_norm):
                        continue

                    new_snapshot[path_norm] = (pid, name)
                    currently_open.add(path_norm)

                    if path_norm not in previously_open:
                        try:
                            size = os.path.getsize(f.path)
                        except OSError:
                            size = ""
                        try:
                            event_queue.put((
                                time.strftime("%H:%M:%S"),
                                "READ",
                                f.path,
                                name,
                                str(pid),
                                str(size),
                            ), block=False)
                        except queue.Full:
                            pass

            try:
                snapshot_dict.clear()
                snapshot_dict.update(new_snapshot)
            except Exception:
                pass

            previously_open = currently_open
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
    def __init__(self, event_queue, root, snapshot_dict=None):
        super().__init__()
        self.event_queue = event_queue
        self.root = os.path.normcase(os.path.abspath(root))
        self.snapshot_dict = snapshot_dict

    def normalize(self, path):
        return os.path.normcase(os.path.abspath(path))
    
    def emit(self, operation, path):
        norm_path = self.normalize(path)
        if not norm_path.startswith(self.root):
            return

        pid = ""
        process = "Watchdog"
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
            self.event_queue.put((
                time.strftime("%H:%M:%S"),
                operation,
                norm_path,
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
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Windows File Detector")
        self.resize(1200, 700)
        
        self.local_queue = queue.Queue(maxsize=10000)

        self.mp_manager = mp.Manager()
        self.open_files_snapshot = self.mp_manager.dict()

        # ETW (READ/WRITE + PID/size)
        self.mp_queue = mp.Queue(maxsize=10000)
        self.queue_reader = None
        self.etw_process = None
        self.etw_status_queue = mp.Queue(maxsize=50)
        self.etw_debug_flag = mp.Value('b', True)
        self.running_flag = mp.Value('b', False)

        # Open file scanner (fallback for PID/READ, runs as a separate
        # process - see the comment on open_file_scan_worker for why)
        self.file_scan_queue = mp.Queue(maxsize=10000)
        self.file_scan_queue_reader = None
        self.file_scan_process = None
        self.file_scan_running_flag = mp.Value('b', False)

        self.observer = None
        self.root = ""
        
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

        self.write_checkbox = QCheckBox(" WRITE")
        self.write_checkbox.setChecked(True)
        self.write_checkbox.setStyleSheet(checkbox_style("#FF4500"))

        self.modify_checkbox = QCheckBox(" MODIFY")
        self.modify_checkbox.setChecked(True)
        self.modify_checkbox.setStyleSheet(checkbox_style("#DA70D6"))

        self.etw_debug_checkbox = QCheckBox(" ETW debug")
        self.etw_debug_checkbox.setChecked(True)
        self.etw_debug_checkbox.setStyleSheet(checkbox_style("#AAAAAA"))
        self.etw_debug_checkbox.setToolTip(
            "Show raw data for ETW events that couldn't be classified as\n"
            "READ/WRITE - use this to figure out the correct event_id/opcode\n"
            "values for your pyetwkit build."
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
        layout.addWidget(self.etw_status)
        
        # Table
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels([
            "Time", "Operation", "File", "Process", "PID", "Size"
        ])
        
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        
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
        """Reads status messages from the ETW process and shows them in
        the UI, so there's no need to guess whether ETW is actually
        working."""
        latest = None
        try:
            while True:
                latest = self.etw_status_queue.get_nowait()
        except queue.Empty:
            pass
        except Exception:
            pass

        if latest is not None:
            active = latest.startswith("active")
            color = "#00FF00" if active else "#FFA500"
            self.etw_status.setText(f"ETW: {latest}")
            self.etw_status.setStyleSheet(f"color: {color}; font-weight: bold;")

    def drain_queue(self):
        """Pulls queued events out in batches."""
        batch = []
        try:
            while True:
                event = self.local_queue.get_nowait()
                batch.append(event)
                if len(batch) >= 200:  # increased to 200
                    break
        except queue.Empty:
            pass
        
        if batch:
            self.process_batch(batch)

    def process_batch(self, batch):
        """Adds a batch of events to the table."""
        if not batch:
            return
        
        self.table.setUpdatesEnabled(False)
        
        try:
            show_read = self.read_checkbox.isChecked()
            show_write = self.write_checkbox.isChecked()
            show_modify = self.modify_checkbox.isChecked()
            
            for timestamp, operation, path, process, pid, size in batch:
                if operation == "READ" and not show_read:
                    continue
                if operation == "WRITE" and not show_write:
                    continue
                if operation in ("MODIFY", "CREATE", "DELETE", "RENAME") and not show_modify:
                    continue
                # DEBUG rows are never filtered by the checkboxes - they are ETW diagnostics
                
                if self.table.rowCount() >= self.MAX_ROWS:
                    self.table.removeRow(0)
                
                row = self.table.rowCount()
                self.table.insertRow(row)
                
                values = [timestamp, operation, path, process, pid, size]
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    
                    if operation == "READ":
                        item.setForeground(Qt.cyan)
                    elif operation == "WRITE":
                        item.setForeground(QColor("#FF6347"))
                    elif operation == "MODIFY":
                        item.setForeground(QColor("#FF00FF"))
                    elif operation == "CREATE":
                        item.setForeground(QColor("#00FF00"))
                    elif operation == "DELETE":
                        item.setForeground(QColor("#FF4444"))
                    elif operation == "RENAME":
                        item.setForeground(QColor("#FFFF00"))
                    elif operation == "DEBUG":
                        item.setForeground(QColor("#888888"))
                    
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

        self.table.setRowCount(0)
        self.search_count.setText("0 / 0")

        # Open-handle scanner - a separate PROCESS (see the comment on
        # open_file_scan_worker), supplies PID/process name and size for
        # Watchdog events, and detects files opened by another process
        self.open_files_snapshot.clear()
        self.file_scan_running_flag.value = True
        self.file_scan_process = mp.Process(
            target=open_file_scan_worker,
            args=(self.file_scan_queue, self.open_files_snapshot, folder, self.file_scan_running_flag),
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
        
        # ETW in a separate process
        self.etw_status.setText("ETW: starting...")
        self.etw_status.setStyleSheet("color: #AAAAAA;")
        self.running_flag.value = True
        self.etw_process = mp.Process(
            target=etw_worker,
            args=(self.mp_queue, folder, self.running_flag, self.etw_status_queue, self.etw_debug_flag),
            daemon=True
        )
        self.etw_process.start()
        
        # Queue reader
        self.queue_reader = QueueReader(self.mp_queue, self.local_queue)
        self.queue_reader.start()
        
        # Start the batch timer
        self.batch_timer.start(self.BATCH_INTERVAL)
        
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.status.setText(f"Monitoring: {folder}")
        self.status.setStyleSheet("color: #00FF00; font-weight: bold;")

    def stop(self):
        self.batch_timer.stop()
        
        # Stop the ETW process
        self.running_flag.value = False
        if self.etw_process:
            self.etw_process.join(timeout=2)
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

        self.open_files_snapshot.clear()
        self._drain_queues()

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
        self.search_count.setText("0 / 0")

        if was_running:
            self.batch_timer.start(self.BATCH_INTERVAL)

        self.status.setText("Table cleared")
        if self.root:
            QTimer.singleShot(1000, lambda: self.status.setText(f"Monitoring: {self.root}"))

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
    