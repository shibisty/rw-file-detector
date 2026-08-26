# Windows File Detector

[![Patreon](https://c5.patreon.com/external/logo/become_a_patron_button.png)](https://www.patreon.com/cw/shibisty)

A PySide6 desktop tool that watches a folder tree on Windows and shows, in
real time, which files are being **created / modified / deleted / renamed**
(via [watchdog](https://pypi.org/project/watchdog/)), and — when possible —
which files are currently being **read / written** at the OS level (via
[ETW](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal),
Event Tracing for Windows), together with the process name, PID, and file
size.

This is meant as a debugging/reverse-engineering aid, e.g. for figuring out
which files a game, installer, or other third-party program actually
touches while it runs.

## Requirements

- Windows (the app refuses to start on any other OS)
- Python 3.9+
- `PySide6`, `watchdog`, `psutil`
- Optional: [`pyetwkit`](https://pypi.org/project/pyetwkit/) for READ/WRITE
  detection via ETW. Without it, the app still works, just without
  ETW-based READ/WRITE events (see [Detection layers](#detection-layers)
  below for the fallback).
- **Administrator rights** are required for the ETW session to start. If
  the app isn't running elevated, ETW READ/WRITE tracking is silently
  unavailable — the ETW status line in the UI will tell you why.

```bash
pip install PySide6 watchdog psutil pyetwkit
```

Run as administrator (right-click → "Run as administrator", or launch from
an elevated terminal):

```bash
python file_detector.py
```

## What you see

| Column    | Meaning                                                              |
|-----------|-----------------------------------------------------------------------|
| Time      | Local time the event was captured                                    |
| Operation | `READ`, `WRITE`, `MODIFY`, `CREATE`, `DELETE`, `RENAME`, or `DEBUG`   |
| File      | Full path of the affected file                                       |
| Process   | Name of the process responsible, if known (`Watchdog` if unknown)    |
| PID       | Process ID, if known                                                 |
| Size      | File size in bytes, if known                                         |

Colors in the table match the checkboxes (READ = cyan, WRITE = orange-red,
MODIFY = magenta, CREATE = green, DELETE = red, RENAME = yellow, DEBUG =
grey).

## Detection layers

Getting reliable READ/WRITE/PID attribution on Windows without kernel
drivers is genuinely hard, so this tool combines three independent
mechanisms, each running in its own OS process so that a failure or a
slow/blocked call in one of them can never freeze the GUI:

1. **Watchdog (filesystem watcher)** — reports `CREATE` / `MODIFY` /
   `DELETE` / `RENAME` reliably and with low overhead, but the OS-level
   filesystem watch API it's built on doesn't expose *which process*
   caused the change, so on its own it can only report `Process: Watchdog`
   with no PID.

2. **ETW (Event Tracing for Windows)** — the only layer that can report
   true `READ`/`WRITE` operations together with the PID that performed
   them, in real time, no matter how briefly the file was open. Requires
   admin rights and the `pyetwkit` package. Runs as a **separate process**
   (`etw_worker`) so that if the kernel session or `pyetwkit` misbehaves,
   only that process is affected.

   The mapping from raw ETW `event_id`/`opcode` values to READ/WRITE isn't
   documented consistently across `pyetwkit` builds — see
   [Tuning ETW event IDs](#tuning-etw-event-ids-etw-debug) below for how to
   calibrate it for your installation.

3. **Open-file handle scanner** (`open_file_scan_worker`) — a fallback/
   supplement that polls `psutil.Process.open_files()` for every running
   process once a second, and:
   - fills in PID/process name/size for `Watchdog` events, by checking
     whether the file was held open by some process at the time;
   - emits a synthetic `READ` event the moment a file under the monitored
     folder newly appears in some process's open-handle list.

   This is a *polling* heuristic based on "the handle is currently open",
   not a true operation trace — a file opened, read, and closed inside one
   polling interval (1 second) will be missed entirely. It also runs as
   its own **separate process**, not a thread: `psutil.Process
   .open_files()` on Windows calls the undocumented `NtQueryObject` API
   per handle, and this is a
   [known issue in psutil](https://github.com/giampaolo/psutil/issues/597)
   — certain handles (e.g. named pipes with pending I/O) can make that
   call block forever without releasing the GIL. Running it in-process as
   a thread would freeze the whole GUI when that happens; running it as a
   separate process means only that process gets stuck, and it's simply
   killed and the scan restarted the next time monitoring starts.

Results from all three layers are funneled into one in-process
`queue.Queue`, batched, and flushed into the table on a 1-second timer.

## Tuning ETW event IDs (ETW debug)

If the **ETW: ...** status line shows `active`, ETW is genuinely running,
but you might still see no `READ`/`WRITE` rows from it if the numeric
`event_id`/`opcode` values used to detect Read/Write in `detect_operation()`
don't match your `pyetwkit` build.

To find the right values:

1. Enable the **ETW debug** checkbox (on by default).
2. Start monitoring and read/write a file inside the monitored folder.
3. Grey `DEBUG` rows will appear in the table (one per distinct
   `event_id` seen, so this won't flood the table), showing something
   like:

   ```
   [path=yes] id=67 opcode=None top=[...] props=[FileName=..., IoSize=..., ...]
   ```

   The `[path=yes/NO]` prefix tells you whether that event carried a
   textual file path in its properties at all. Some raw ETW File I/O
   events reference the file only via a `FileObject`/`FileKey` pointer
   (resolved separately, once, when the file is opened) rather than a
   path string — if you consistently see `[path=NO]` on events that look
   like read/write activity, that's the reason no path-based event ever
   reaches the table for them.

4. Once you've identified the correct IDs, edit `READ_EVENT_IDS` /
   `WRITE_EVENT_IDS` near the top of `etw_worker()` in `file_detector.py`.
5. Turn the **ETW debug** checkbox back off once you're done — it can be
   toggled live, without restarting monitoring.

## UI features

- **Start / Stop** — begin/end monitoring of the selected folder.
- **Clear** — empties the table and all in-flight queues. Note: while
  monitoring is active and files are changing quickly (e.g. a test
  program writing continuously), new rows can reappear almost
  immediately after Clear — that's expected, not a bug; Clear doesn't
  pause monitoring.
- **Copy** / `Ctrl+C` — copies the selected row(s) to the clipboard as
  tab-separated text (with header). Select multiple rows with
  click+drag, `Ctrl+click`, or `Shift+click`.
- **Export CSV** — exports the selected rows, or all currently visible
  (i.e. not search-filtered) rows if nothing is selected, to a `.csv`
  file.
- **READ / WRITE / MODIFY checkboxes** — filter which operation types are
  shown. `DEBUG` rows always show regardless of these checkboxes.
- **ETW debug checkbox** — see [Tuning ETW event IDs](#tuning-etw-event-ids-etw-debug).
- **Search** — filters the table by any field, live, and continues to
  apply to newly arriving rows (not just the ones present when you
  started typing).
- **Browse...** — pick a folder. If no folder was previously saved for
  this user, defaults to the user's home directory.

## Known limitations

- Windows only.
- ETW READ/WRITE tracking requires administrator privileges and a working
  `pyetwkit` installation; without either, you still get `CREATE` /
  `MODIFY` / `DELETE` / `RENAME` from Watchdog, plus best-effort `READ` /
  PID attribution from the open-file scanner.
- The open-file scanner is polling-based (1-second interval) and will
  miss files that are opened, read/written, and closed faster than that.
- `MAX_ROWS` caps the table at 2000 rows; older rows are dropped from the
  top as new ones arrive.

[![Patreon](https://c5.patreon.com/external/logo/become_a_patron_button.png)](https://www.patreon.com/cw/shibisty)

If this project helps you, consider supporting its development on Patreon ❤️
  
