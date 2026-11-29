# Windows File Detector

[![Patreon](https://c5.patreon.com/external/logo/become_a_patron_button.png)](https://www.patreon.com/cw/shibisty)

![Screenshot](_example/Screenshot_1.png)

A PySide6 desktop tool that watches a folder tree on Windows and shows, in
real time:

- which files are being **read and written**, by **which process**, and how
  much (via [ETW](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal),
  Event Tracing for Windows);
- which files a process **opens** or already holds open;
- which files are **created / modified / deleted / renamed** (via
  [watchdog](https://pypi.org/project/watchdog/)), with the responsible
  process filled in from what ETW saw.

It is meant as a debugging and reverse-engineering aid: finding out which
files a game, installer or other third-party program actually touches while
it runs. No kernel driver is involved.

## Requirements

- Windows 10 or 11 (the app refuses to start on any other OS)
- Python 3.10+
- `PySide6`, `watchdog`, `psutil`
- [`pyetwkit`](https://pypi.org/project/pyetwkit/) **3.1.0 or newer** for
  READ / WRITE. Older versions decode only a fixed handful of event fields,
  which is enough for OPEN but not for READ / WRITE; the status line says so
  when that is the case.
- **Administrator rights**, required by ETW.

```bash
pip install -U PySide6 watchdog psutil pyetwkit
```

Run it elevated (right-click → "Run as administrator", or from an elevated
terminal):

```bash
python file_detector.py
```

Without `pyetwkit` or without administrator rights the app still runs, in a
reduced mode: file changes from the watcher, plus OPEN rows from a slow
periodic scan of open handles. The **ETW:** line under the folder path always
says which mode is active and why.

## What you see

| Column    | Meaning                                                                    |
|-----------|----------------------------------------------------------------------------|
| Time      | Local time of the event                                                    |
| Operation | see below                                                                  |
| File      | Full path of the file                                                      |
| Process   | Process responsible; `?` if it could not be determined                     |
| PID       | Its process id                                                             |
| Size      | Size of the file in bytes at that moment                                   |
| Ops       | READ / WRITE / OPEN: number of calls summed up in the row                  |
| Bytes     | READ / WRITE: number of bytes requested by those calls                     |

| Operation                              | Source        | Meaning                                                    |
|----------------------------------------|---------------|------------------------------------------------------------|
| `READ`, `WRITE`                        | ETW           | The process really read / wrote the file                   |
| `OPEN` with a number in Ops            | ETW           | The process opened the file that many times                |
| `OPEN` with Ops empty                  | handle scan   | The process holds the file open (found by scanning)        |
| `CREATE`, `MODIFY`, `DELETE`, `RENAME` | watcher       | The file changed on disk                                   |
| `DEBUG`                                | ETW worker    | Diagnostics, shown while "ETW debug" is ticked             |

A file can be read thousands of times per second, so READ / WRITE / OPEN are
not shown call by call: there is **one row per process and file per second**,
with the number of calls in Ops and the bytes in Bytes. A file that is being
read "right now" is one that keeps producing a new READ row every second.

## How it works

Three sources run side by side, each in its own OS process so that a slow or
stuck call in one of them cannot freeze the window.

### 1. ETW: who reads, writes and opens

The worker listens to the `Microsoft-Windows-Kernel-File` provider in an
ordinary real-time ETW session. A Read or Write event does not contain a file
name. It carries `FileObject` (one particular open handle) and `FileKey` (the
file itself); the name comes in the Create event that opened the handle. The
worker therefore remembers `FileObject → path` for every open inside the
monitored folder and resolves each read and write through that table. The
process comes from the event header (or from the thread that issued the I/O,
when the two differ).

`pyetwkit`'s own `KernelSession` is not used: in every release checked
(1.0.0 – 3.2.0) it enables process events only, whatever flags are set, and
never delivers a file event.

**Files that were already open when you pressed Start.** Their Create event
happened earlier, so their handles are unknown. The handle scan (below) lists
them, the worker reads one byte of each through a handle of its own, and that
read ties the file's `FileKey` to its path; from then on activity on the
older handles is named as well. This needs the file to be readable by a
second process. A file the other program opened exclusively stays unnamed
until that program reopens it.

### 2. Handle scan: what was open before Start

`psutil` lists the open files of every process. Its first pass finds the
files that are already open (shown as OPEN rows with Ops empty) and passes
them to the ETW worker. After that it goes idle if ETW is delivering, because
ETW reports every later open as it happens. If ETW is not available it keeps
scanning and is the only source of OPEN rows.

It runs as a separate process on purpose. Some handles never answer a name
query (a pipe blocked in a synchronous read, a file on an unreachable share).
`psutil` queries them on a helper thread with a timeout, but in `psutil`
releases before 8.0 a timed-out query could deadlock the calling process
([psutil #1967](https://github.com/giampaolo/psutil/issues/1967)), which
inside the GUI process means a frozen window. A scan is also slow in those
releases, around 0.2 s per process, so a full pass can take tens of seconds;
processes started from the monitored folder are scanned first.

### 3. Watcher: what changed on disk

`watchdog` reports CREATE / MODIFY / DELETE / RENAME. These notifications do
not say who made the change, so each such row waits up to 2.5 seconds for
ETW's account of the same file and then takes its process from it: first
choice is the process that wrote, created, truncated, deleted or renamed the
file; otherwise the one that last opened it. If nothing turns up, the Process
column shows `?`.

## The ETW status line

| It says                                              | Meaning                                                                 |
|------------------------------------------------------|-------------------------------------------------------------------------|
| `active (pyetwkit X) - N file events - in this folder: …` | Working. The counters show how much was seen in total and in the folder |
| `pyetwkit X cannot decode read/write events …`       | `pyetwkit` is older than 3.1.0: `pip install -U pyetwkit`                |
| `session is running, but no file events have arrived` | The session started but the provider is silent; tick "ETW debug" and check the grey rows |
| `not running as administrator …`                     | Restart the app elevated                                                 |
| `pyetwkit is not installed …`                        | `pip install pyetwkit`                                                   |
| `cannot map this folder to a kernel device path …`   | Network and virtual drives are not supported for READ / WRITE            |
| `… events lost (system too busy)`                    | Events arrived faster than they could be processed; counts are a lower bound |

With **ETW debug** ticked the table also gets a few grey rows: how the kernel
names the monitored folder, and one raw sample of each kind of event received.
They are the first thing to look at if READ / WRITE rows do not appear.

## UI

- **Start / Stop** — begin / end monitoring of the selected folder.
- **Clear** — empties the table and the pending queues. Monitoring continues,
  so new rows can appear straight away.
- **Copy** / `Ctrl+C` — copies the selected rows as tab-separated text with a
  header. Select several rows with drag, `Ctrl+click` or `Shift+click`.
- **Export CSV** — exports the selected rows, or all rows that pass the
  search filter if nothing is selected.
- **READ / WRITE / OPEN / MODIFY** — which operations are recorded. MODIFY
  covers all four watcher operations. Unticked operations are not added to
  the table at all.
- **Search** — filters by any column, live, including rows that arrive later.
- **Browse…** — pick the folder. With no previous folder saved it starts in
  your home directory.

## Limitations

- **Start the detector before the program you want to watch** when you can.
  Everything opened after Start is named exactly; files opened earlier depend
  on the recovery described above.
- **Memory-mapped files.** A program that maps a file and reads it through
  memory issues no read calls. It shows up only when Windows has to load
  pages from disk, not on every access.
- **Delay.** ETW hands events over in batches, so READ / WRITE / OPEN rows
  appear one to two seconds after the fact (the Time column shows when it
  really happened).
- **The System process.** Cache flushes and read-ahead that Windows performs
  on a program's behalf are hidden, since the program's own read or write is
  already listed. Other activity of System (PID 4) is shown.
- **Very short-lived processes.** A process that exits within about a second
  of touching a file may be listed as `PID 1234` without a name.
- **Failed opens and folders** are not listed.
- **Network drives, and folders that are mount points of another volume,**
  are not supported by the ETW part; the watcher still works there.
- **History before Start does not exist.** Windows keeps no record of who
  read a file in the past. (The only built-in way to get one is to enable
  file-system auditing on the folder in advance; the Security log then
  records event 4663 for each access.)
- **Table size.** The table keeps the newest 2000 rows (`MAX_ROWS`).
- If the app is killed rather than closed, its ETW session
  (`FileDetector-KernelFile`) may stay behind. The next Start removes it;
  so does `logman stop FileDetector-KernelFile -ets`.
- [Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
  remains the reference tool for this job (it uses a kernel driver). If the
  two ever disagree about who read a file, trust Process Monitor.

[![Patreon](https://c5.patreon.com/external/logo/become_a_patron_button.png)](https://www.patreon.com/cw/shibisty)

If this project helps you, consider supporting its development on Patreon ❤️
  
