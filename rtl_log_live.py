#!/usr/bin/env python3
"""
rtl_log_live.py - REAL-TIME LOG UART capture + decode on Linux.

Replaces the two-step "dd to a .bin, then decode the .bin later" workflow:
bytes are read from the source, framed and decoded as they arrive, and each
decoded line is printed/written immediately (line-flushed).

This is a behaviour reconstruction for authorized interoperability research,
NOT a copy of DebugAnalyzer and NOT source-code recovery. It reuses the static
evidence documented in rtl_log_decode.py (frame layout, .TRACE address map).
See that file's "STATIC INFERENCE, NOT RUNTIME-PROVEN" caveats: vararg width,
%s encoding and payload layout still need one official .log for diff validation.

Supported sources (all pure Python standard library, no pyserial required):
  serial  LOG UART, e.g. /dev/ttyUSB0 at 2000000 baud (default)
  stdin   pipe from any capture tool: cat /dev/ttyUSB0 | rtl_log_live.py ...
  tcp     socket from a remote/ser2net capture frontend
  file    follow a growing capture file (or paced replay for testing)

Typical use:
  # 1) verify the adapter can really do 2M (coreutils, one-off)
  sudo stty -F /dev/ttyUSB0 2000000 raw -echo -ixon -ixoff -crtscts
  stty -F /dev/ttyUSB0 speed            # must print 2000000

  # 2) live capture + live decode, keep raw bytes for cross-checking
  python3 rtl_log_live.py --port /dev/ttyUSB0 --baud 2000000 \
      --trace app/opener/bin/app.trace --out live.log --save-raw live_raw.bin

  # 3) no hardware: replay a file at ~20 KB/s and watch output arrive live
  python3 rtl_log_live.py --source file --path raw.bin --no-follow \
      --replay-rate 20000 --trace app/opener/bin/app.trace

Silence detection (--gap-warn, default 12.0 s, 0 = off):
  When no LOG bytes arrive for N seconds a [gap] warning goes to stderr, the
  last decoded seq/it is printed, and the warning repeats with back-off
  (N, 2N, 4N ... capped at 10 s) until traffic resumes. This separates "the
  firmware printed nothing" from "the firmware printed but the SDK log
  transport stopped draining the buffer" -- during the latter the RAM counters
  keep counting, so the cumulative values in the first heartbeat after
  recovery are NOT live events.
  If the firmware only prints a ~10 s heartbeat, EVERY normal idle cycle looks
  like a gap at a 2 s threshold -- that is exactly the false-positive trap seen
  on 2026-11-30 (6 reported gaps, 5 of them were plain "no key pressed" idle
  windows). The default is therefore 12 s, just above one heartbeat period.
  Keep stderr visible (don't 2>/dev/null) or you will hide the warning.
  NOTE: [stats periodic] and [gap] lines are produced by THIS script, not by
  the board. They never interrupt or gate key events; they are the *result* of
  the byte stream having stopped. Do not read them as a trigger.

Frame accounting in the stats line (after the '|'):
  Every frame is counted by where it went -- decoded, hidden (binary/BT snoop,
  pass --show-binary to see), index-miss (app.trace does not have that index),
  no-format, string, checksum, short. "frames=N but decoded=M" means the rest
  produced no text line; the breakdown names them instead of leaving M<N a
  mystery.
  seq-lost counts SeqNo jumps: frames the firmware numbered (SeqNo is assigned
  at emit time) but the host never received. SeqNo is only compared within the
  SAME subtype, because the SDK keeps a separate uint8 counter per log stream;
  mixing them reports absurd losses (4995 "lost" after 383 received). A backward
  jump inside one subtype counts as seq-breaks, not loss.

Attribution table at exit (--no-attrib to skip):
  The stats line can only say HOW MANY frames produced no line. This table
  says WHAT they were, broken down by subtype -> kind with a payload prefix:

    [attrib] subtype        kind        frames    bytes  first payload[0:16]
    [attrib] 0x15 LOWERSTACK   hidden       354    41233  00010203...

  Use it to tell an SDK startup burst (LOWERSTACK / *_SNOOP binary frames
  eating the shared log buffer) from frames only app.trace can resolve.

Silence clustering at exit (only when --gap-warn > 0):
  A single [gap] line only says "we went silent for 20 s". The [burst] table
  puts every silence side by side: episode count, total silent seconds / run
  time, per-episode duration, the good window between episodes (seconds /
  bytes / B/s), and the first bytes that arrived on resume compared with what
  a normal window of that length would have produced. >=3 clustered episodes
  means a chronic recurring stall rather than a one-off boot transient; a tiny
  resume batch means frames were dropped wholesale, not queued and replayed;
  a good-window rate that jumps around points at another log stream contending
  for the shared buffer. Read it together with [attrib] for the "who wins the
  log channel" question.
  The [burst] table also reconciles the frame-header `it` (a 16-bit ~1 ms
  firmware clock) across each silence: if it advanced by exactly the silence
  length, the firmware kept running and only the LOG transport stalled; a
  mismatch means a power-on / reset boundary (excluded from the fault totals)
  or a firmware clock stall. That separates "waiting to power the board" from
  a real outage without any extra hardware.

Kernel UART error counters (tty sources only):
  On open the driver's counters are sampled via TIOCGICOUNT and re-read at
  every stats line; the delta is printed as
    uart[frame=0 ovr=0 par=0 brk=0 bufovr=0]
  bufovr (buffer overrun) counts bytes THIS process's read loop was too slow
  to drain. Zero bufovr alongside a large seq-lost means the host side is
  clean and the loss is upstream -- firmware log transport, adapter, or wire.
  That is the cheap way to split "firmware dropped it" from "we dropped it"
  without a scope.

Serial read model (2026-11-30, IMPORTANT -- this was the "silent gap" bug):
  Do NOT gate os.read() behind select()/poll() on a Linux USB-serial tty, and
  do NOT put a short timeout on that read either. Several drivers only submit
  the next bulk-IN URB while a read request is pending, and poll() only reports
  readability after a completed URB has been pushed into the tty ldisc. A
  select()-then-read loop can stall that chain: the board keeps transmitting,
  the adapter FIFO silently overflows, and the host sees 12..50 s of ZERO
  bytes with no checksum errors, no short frames and no buf_overrun, while the
  frame-header `it` still advances by exactly the silence length. DebugAnalyzer
  never shows this because it keeps an overlapped ReadFile pending at all times.

  The A/B run on 2026-11-30 settled which read shape actually works:
      cat /dev/ttyUSB0 | rtl_log_live.py --source stdin   -> 0 long silences
      --source serial, O_RDWR + VMIN=0/VTIME=1 (100 ms) -> 25 s silences remain
  A 100 ms VTIME timeout makes the driver cancel and re-submit its bulk-IN URB
  every 100 ms; on this adapter that chain still stalls. `cat` uses O_RDONLY +
  VMIN=1/VTIME=0: a read that blocks until bytes arrive and is NEVER cancelled.

  --serial-mode cat (DEFAULT) now reproduces `cat` inside the tool: O_RDONLY,
  VMIN=1/VTIME=0, no TCIFLUSH, and a dedicated daemon reader thread so the
  main loop still wakes every 200 ms for [gap], stats and Ctrl-C. The port is
  opened O_RDWR only when --assert-dtr-rts / --deassert-dtr-rts is requested.
  --serial-mode vtime keeps the old O_RDWR + VMIN=0/VTIME=1 + TCIFLUSH path as
  an A/B control. [serial] prints the chosen mode and the DTR/RTS/CTS/DSR/DCD
  levels for direct comparison with the Windows tool.

Residual single-frame loss (2026-11-30, [integ] table):
  `cat` removed the long silences but a few key events still disappear. Offline
  replay of raw_cat.bin proved the parser is NOT responsible: one-shot and
  64-byte-chunked replay both give events=627 ok=623 checksum=4 short=0
  discarded=614B, identical to the live final stats. 314B of that is BOOT/ROM
  plaintext; the other 300B is 6 runtime runs whose frame header (SYNC or its
  leading bytes) was damaged on the wire while the [DBG][PROBE] payload text
  survived intact. The [integ] exit table names every discarded run by absolute
  byte offset, length, class and full printable text. --recover-bad-sync can
  rebuild the subset where ONLY the SYNC byte was corrupted (1 of 6 in that
  sample); it is off by default because it is a heuristic.

  A later 13:38 capture showed a SECOND, worse mode: seq 254->4 across one
  KSTOP hold proves 5 LIVE frames were emitted, but only 114B of head/tail
  fragments arrived -- ~276B (about 3.5 frames) vanished BEFORE the host.
  [integ] now brackets each run with the good frames immediately before/after
  it and uses the uint8 SeqNo wrap to print an exact net-byte-loss figure:
  net ~ 0 => header bit-flips (check uart[frame=...] / 2 M signal integrity);
  net > 1 frame => a whole block was lost upstream (check USB / driver /
  host read latency). Do not send both modes down the same debugging path.

  [salvage] goes one step further: it reads the `tick=NNN` stamps still visible
  inside the damaged bytes and diffs them against the ticks that decoded
  cleanly, so "some key events went missing" becomes a named list of instants.
  The 2026-11-30 11:55 capture showed a KSTOP hold from tick 928..948 where
  only 8 of 21 LIVE lines decoded: 6 ticks were recoverable from [integ] runs,
  1 from a valid-header-but-corrupt-payload <DIRECT> frame, 6 lost entirely --
  all inside a single ~2 s burst at 11:55:29..31. Note that a long stretch with
  NO LIVE lines is usually NOT loss: [LIVE] only prints while a key is held,
  and the heartbeat's cumulative down_ev/press/release counters stay flat
  across a true no-key-press idle window.

Stop with Ctrl-C / SIGTERM, or use --timeout N for unattended runs.
Start the decoder BEFORE powering the board (boot logs are bursty).
"""

import argparse
import collections
import copy
import datetime
import errno
import fcntl
import glob
import os
import queue
import re
import select
import signal
import socket
import struct
import sys
import termios
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rtl_log_decode import (  # noqa: E402
    END_FLG_1, END_FLG_2, SPEC_RE, SUBTYPE_NAMES, SYNC_WORD, DecodeContext,
    FrameParser, TraceDB, decode_frame, format_line, frame_meta, words_le,
)

# Linux asm-generic termios2 ioctl (x86_64 / arm64 / riscv). Used only for
# baud rates that have no B<rate> constant in Python's termios module.
TCGETS2 = 0x802C542A
TCSETS2 = 0x402C542B
TERMIOS2 = struct.Struct("<4I B 19B 2I")   # 44 bytes: flags, line, cc[19], ispeed, ospeed
BOTHER = 0o10000                            # CBAUDEX / "custom integer baud"
READ_SIZE = 65536

# TIOCGICOUNT: the kernel's own UART error counters.
# struct serial_icounter_struct = 4 ints (cts/dsr/rng/dcd) + rx + tx
#   + frame + overrun + parity + brk + buf_overrun + reserved[9] = 20 ints.
# buf_overrun is the decisive one for this project: it counts bytes the driver
# threw away because userspace did not drain the tty fast enough. If it stays 0
# across a capture that lost 143 frames, the host is NOT dropping anything and
# the loss is upstream (firmware log transport / adapter / wire) - which is
# exactly the fork this tool is meant to settle.
TIOCGICOUNT = 0x545D
ICOUNTER = struct.Struct("<20I")
ICOUNT_FIELDS = ("frame", "overrun", "parity", "brk", "buf_overrun")
ICOUNT_SLICE = slice(6, 11)          # after cts/dsr/rng/dcd/rx/tx

# Modem control lines. Some boards gate LOG UART output on DTR/RTS or use
# RTS/CTS flow control; DebugAnalyzer drives these explicitly. Reading them
# back at open makes our configuration directly comparable with the Windows
# tool instead of guessing.
TIOCMGET = 0x5415
TIOCMBIS = 0x5416
TIOCMBIC = 0x5417
TIOCM_DTR = 0x002
TIOCM_RTS = 0x004
TIOCM_CTS = 0x020
TIOCM_DCD = 0x040
TIOCM_DSR = 0x100


def serial_error_counts(fd):
    """Kernel UART error counters for a tty fd, or None if unsupported.

    Values are cumulative since the port was opened - read them at open time
    and again at close to get the delta for the run.
    """
    if fd is None:
        return None
    try:
        raw = fcntl.ioctl(fd, TIOCGICOUNT, bytes(ICOUNTER.size))
    except (OSError, ValueError, TypeError):
        return None
    if len(raw) < ICOUNTER.size:
        return None
    vals = ICOUNTER.unpack(raw[:ICOUNTER.size])
    return dict(zip(ICOUNT_FIELDS, vals[ICOUNT_SLICE]))


def iocount_delta(first, last):
    """Per-run delta between two serial_error_counts() samples."""
    if not first or not last:
        return None
    return {k: last[k] - first[k] for k in ICOUNT_FIELDS}


def modem_status(fd):
    """Human-readable DTR/RTS/CTS/DSR/DCD levels, or None if unsupported."""
    if fd is None:
        return None
    try:
        raw = fcntl.ioctl(fd, TIOCMGET, struct.pack("I", 0))
        m = struct.unpack("I", raw[:4])[0]
        return "DTR=%d RTS=%d CTS=%d DSR=%d DCD=%d" % (
            bool(m & TIOCM_DTR), bool(m & TIOCM_RTS), bool(m & TIOCM_CTS),
            bool(m & TIOCM_DSR), bool(m & TIOCM_DCD))
    except (OSError, ValueError, TypeError, struct.error):
        return None


STOP = False


def _on_signal(signum, frame):
    global STOP
    STOP = True


# ---------------------------------------------------------------------------
# Byte sources
# ---------------------------------------------------------------------------

class FdSource:
    """Read from a non-blocking fd (stdin / pipe). None = no data yet,
    b"" = end of stream.

    2026-11-30: do NOT gate os.read() behind select(). On Linux USB-serial
    drivers select()/poll() can stay "not readable" while bytes are already
    queued in the adapter, and the driver only submits the next bulk-IN URB
    while a read request is pending. A select()-then-read reader deadlocks
    that chain and produces tens of seconds of apparent silence even though
    the board is transmitting -- DebugAnalyzer keeps an overlapped ReadFile
    pending and never shows those gaps. Always issue os.read() first and use
    select() only as a cheap idle wait.
    """

    def __init__(self, fd, label, eof_on_empty=True, restore=None):
        self.fd = fd
        self.label = label
        self.eof_on_empty = eof_on_empty
        self.restore = restore
        # read() issues os.read() unconditionally, so the fd MUST be
        # non-blocking or an idle stdin/pipe would hang forever. Serial no
        # longer uses FdSource (it has SerialSource + VTIME), so this only
        # affects inherited stdin/pipe descriptors.
        try:
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
        except OSError:
            pass

    def _raw_read(self):
        try:
            return os.read(self.fd, READ_SIZE)
        except (BlockingIOError, InterruptedError):
            return None
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return None
            raise

    def read(self, timeout):
        # Always keep a read request in flight; see the class docstring.
        data = self._raw_read()
        if data is not None:
            return data if data else (b"" if self.eof_on_empty else None)
        try:
            readable, _, _ = select.select([self.fd], [], [], timeout)
        except (InterruptedError, OSError):
            return None
        if not readable:
            return None
        data = self._raw_read()
        if data is None:
            return None
        return data if data else (b"" if self.eof_on_empty else None)

    def close(self):
        if self.restore is not None:
            try:
                termios.tcsetattr(self.fd, termios.TCSANOW, self.restore)
            except termios.error:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass


class SerialSource:
    """Blocking tty read with a 100 ms timeout (VMIN=0, VTIME=1).

    This mirrors what DebugAnalyzer does: an overlapped ReadFile is kept
    pending on the port at all times. A pending read is what keeps Linux
    USB-serial drivers submitting bulk-IN URBs; the old select()-gated
    FdSource could stall that chain and make a healthy board look silent for
    12..50 s while the firmware clock kept running (Δit == silence length,
    zero bytes, zero checksum errors, zero buf_overrun). No select() here at
    all -- os.read() itself is the wait, and b"" on VTIME timeout simply
    means "no data yet" (a tty never signals EOF).
    """

    def __init__(self, fd, label, restore=None):
        self.fd = fd
        self.label = label
        self.restore = restore

    def read(self, timeout):
        try:
            data = os.read(self.fd, READ_SIZE)
        except InterruptedError:
            return None
        except OSError as exc:
            if exc.errno == errno.EINTR:
                return None
            if exc.errno in (errno.EIO, errno.ENODEV, errno.EBADF):
                # Adapter unplugged / port disappeared: end the stream
                # cleanly so finish() still emits [burst] and final stats.
                return b""
            raise
        return data or None

    def close(self):
        if self.restore is not None:
            try:
                termios.tcsetattr(self.fd, termios.TCSANOW, self.restore)
            except termios.error:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass


class CatSerialSource:
    """cat(1)-equivalent reader: a *never cancelled* blocking read in a daemon
    thread, with chunks handed to the main loop through a queue.

    This is the model the 2026-11-30 A/B proved good:
      cat /dev/ttyUSB0 | rtl_log_live.py --source stdin   -> 0 long silences
      rtl_log_live.py --source serial (VMIN=0/VTIME=1)   -> 25 s silences remain

    VMIN=1/VTIME=0 means os.read() blocks until bytes actually arrive and is
    NEVER torn down on a timer. The previous SerialSource used VMIN=0/VTIME=1,
    i.e. a 100 ms timeout: every timeout makes the USB-serial driver cancel and
    re-submit its bulk-IN URB, and on some drivers that chain stalls for tens of
    seconds. A dedicated reader thread keeps the read posted forever while the
    main loop still wakes every `timeout` seconds for [gap], stats and Ctrl-C.
    """

    def __init__(self, fd, label, restore=None):
        self.fd = fd
        self.label = label
        self.restore = restore
        self.q = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._pump, daemon=True,
                                        name="serial-reader")
        self._thread.start()

    def _pump(self):
        while not self._stop.is_set():
            try:
                data = os.read(self.fd, READ_SIZE)
            except InterruptedError:
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                # Adapter unplugged / fd closed: end the stream cleanly so the
                # main loop still emits [burst] and the final stats.
                self.q.put(b"")
                return
            if not data:
                self.q.put(b"")
                return
            self.q.put(data)

    def read(self, timeout):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        self._stop.set()
        if self.restore is not None:
            try:
                termios.tcsetattr(self.fd, termios.TCSANOW, self.restore)
            except termios.error:
                pass
        try:
            os.close(self.fd)
        except OSError:
            pass


class TcpSource:
    def __init__(self, host, port, timeout=5.0):
        self.sock = socket.create_connection((host, port), timeout)
        self.sock.setblocking(False)
        self.label = "tcp://%s:%d" % (host, port)

    def read(self, timeout):
        # Same "keep a read posted" rule as FdSource: try recv first, fall
        # back to select() only when the socket is idle.
        try:
            data = self.sock.recv(READ_SIZE)
        except (BlockingIOError, InterruptedError):
            data = None
        if data is not None:
            return data        # b"" from recv == peer closed
        try:
            readable, _, _ = select.select([self.sock], [], [], timeout)
        except (InterruptedError, OSError):
            return None
        if not readable:
            return None
        try:
            data = self.sock.recv(READ_SIZE)
        except (BlockingIOError, InterruptedError):
            return None
        return data

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class FileSource:
    """Follow a growing raw file, optionally paced to a fixed byte rate."""

    def __init__(self, path, follow=True, rate=0, chunk=4096, poll=0.05):
        self.path = path
        self.follow = follow
        self.rate = rate
        self.chunk = chunk
        self.poll = poll
        self.fh = open(path, "rb")
        st = os.fstat(self.fh.fileno())
        self.ident = (st.st_dev, st.st_ino)
        self.tokens = 0.0
        self.last = time.monotonic()
        self.label = "file://%s%s" % (path, " (follow)" if follow else "")

    def read(self, timeout):
        now = time.monotonic()
        elapsed = now - self.last
        self.last = now
        if self.rate:
            self.tokens = min(float(self.rate), self.tokens + elapsed * self.rate)
            want = int(self.tokens)
            if want <= 0:
                time.sleep(min(self.poll, 0.02))
                return None
            want = min(want, self.chunk)
        else:
            want = READ_SIZE
        data = self.fh.read(want)
        if data:
            if self.rate:
                self.tokens -= len(data)
            return data
        if not self.follow:
            return b""
        # Detect rotation/truncation so a restarted capture is picked up.
        try:
            st = os.stat(self.path)
            if (st.st_dev, st.st_ino) != self.ident:
                self.fh.close()
                self.fh = open(self.path, "rb")
                self.ident = (st.st_dev, st.st_ino)
            elif st.st_size < self.fh.tell():
                self.fh.seek(0)
        except OSError:
            pass
        time.sleep(self.poll)
        return None

    def close(self):
        self.fh.close()


class MemorySource:
    """Selftest-only: emit a synthetic byte stream in small chunks."""

    def __init__(self, data, chunk=5):
        self.data = data
        self.chunk = chunk
        self.pos = 0
        self.label = "selftest://synthetic-frames"

    def read(self, timeout):
        if self.pos >= len(self.data):
            return b""
        part = self.data[self.pos:self.pos + self.chunk]
        self.pos += len(part)
        return part

    def close(self):
        pass


# ---------------------------------------------------------------------------
# Serial port setup (termios / termios2, no third-party module)
# ---------------------------------------------------------------------------

def _raw_attrs(attrs, vmin=1, vtime=0):
    attrs[0] = 0                       # iflag: no BRKINT/ICRNL/IXON/IXOFF/...
    attrs[1] = 0                       # oflag: no OPOST (no byte rewriting)
    cflag = attrs[2]
    # Keep the existing CBAUD bits: tcsetattr derives c_cflag baud bits from
    # attrs[4]/attrs[5]. Clearing CBAUD here would risk a B0 (hangup).
    for name in ("CSIZE", "PARENB", "CRTSCTS"):
        bit = getattr(termios, name, 0)
        if bit:
            cflag &= ~bit
    cflag |= termios.CS8 | getattr(termios, "CREAD", 0) | termios.CLOCAL
    attrs[2] = cflag
    attrs[3] = 0                       # lflag: no ICANON/ECHO/ISIG
    cc = list(attrs[6])
    # vmin/vtime are chosen by open_serial(): cat mode uses 1/0 (block until
    # bytes arrive, NEVER cancelled by a timer); vtime mode uses 0/1 (100 ms
    # timeout, kept only as an A/B control). Both keep a read request posted
    # in the driver, which is what the USB-serial URB chain needs.
    cc[termios.VMIN] = vmin
    cc[termios.VTIME] = vtime
    attrs[6] = cc
    return attrs


def _apply_termios2(fd, baud, vmin=1, vtime=0):
    """Set an arbitrary integer baud via BOTHER. Returns (ispeed, ospeed) or None."""
    try:
        raw = fcntl.ioctl(fd, TCGETS2, bytes(TERMIOS2.size))
        if len(raw) < TERMIOS2.size:
            return None
        vals = list(TERMIOS2.unpack(raw[:TERMIOS2.size]))
        vals[0] = 0
        vals[1] = 0
        cflag = vals[2]
        for name in ("CSIZE", "PARENB", "CRTSCTS", "CBAUD"):
            bit = getattr(termios, name, 0)
            if bit:
                cflag &= ~bit
        cflag |= termios.CS8 | getattr(termios, "CREAD", 0) | termios.CLOCAL | BOTHER
        vals[2] = cflag
        vals[3] = 0
        vals[5 + termios.VMIN] = vmin    # vals[5:24] == c_cc[19]
        vals[5 + termios.VTIME] = vtime
        vals[24] = baud               # c_ispeed
        vals[25] = baud               # c_ospeed
        fcntl.ioctl(fd, TCSETS2, TERMIOS2.pack(*vals))
        back = fcntl.ioctl(fd, TCGETS2, bytes(TERMIOS2.size))
        v2 = TERMIOS2.unpack(back[:TERMIOS2.size])
        return v2[24], v2[25]
    except (OSError, struct.error):
        return None


def open_serial(port, baud, rtscts=False, assert_dtr_rts=False,
                deassert_dtr_rts=False, mode="cat"):
    """Open and configure a raw 8N1 UART.

    mode="cat" (default, verified 2026-11-30) reproduces `cat /dev/ttyUSB0`:
    O_RDONLY (so DTR/RTS are not raised by opening), VMIN=1/VTIME=0 (a read
    that blocks until bytes arrive and is NEVER torn down on a timer), no
    TCIFLUSH, and a dedicated reader thread so the main loop can still poll
    for [gap]/stats/Ctrl-C. This produced ZERO long silences in the A/B test.

    mode="vtime" is the older O_RDWR + VMIN=0/VTIME=1 + TCIFLUSH path, kept
    only as an A/B control: its 100 ms read timeout cancels and re-submits the
    USB-serial URB every 100 ms, which on this adapter still caused 25 s gaps.
    """
    cat = (mode == "cat")
    need_write = (assert_dtr_rts or deassert_dtr_rts) or (not cat)
    flags = os.O_NOCTTY | (os.O_RDWR if need_write else os.O_RDONLY)
    try:
        fd = os.open(port, flags)
    except PermissionError:
        # Locked-down / write-protected device node: retry read-only. We lose
        # DTR/RTS control but the read model is unchanged.
        fd = os.open(port, os.O_RDONLY | os.O_NOCTTY)
        need_write = False
    vmin, vtime = (1, 0) if cat else (0, 1)
    try:
        saved = termios.tcgetattr(fd)
        const = getattr(termios, "B%d" % baud, None)
        if const is not None:
            attrs = _raw_attrs(termios.tcgetattr(fd), vmin=vmin, vtime=vtime)
            attrs[4] = attrs[5] = const
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
            method = "termios B%d" % baud
            actual = baud
        else:
            speeds = _apply_termios2(fd, baud, vmin=vmin, vtime=vtime)
            if speeds is None:
                raise RuntimeError(
                    "cannot set baud %d: no B%d constant and TCSETS2/BOTHER failed "
                    "(driver may not support custom rates)" % (baud, baud))
            method = "termios2 BOTHER"
            actual = speeds[0]
        # Optional hardware flow control: use the termios2 path so the BOTHER
        # ispeed/ospeed fields are preserved on custom-baud setups.
        if rtscts:
            bit = getattr(termios, "CRTSCTS", 0)
            if bit:
                try:
                    raw = fcntl.ioctl(fd, TCGETS2, bytes(TERMIOS2.size))
                    v = list(TERMIOS2.unpack(raw[:TERMIOS2.size]))
                    v[2] |= bit
                    fcntl.ioctl(fd, TCSETS2, TERMIOS2.pack(*v))
                    method += " + CRTSCTS"
                except (OSError, struct.error):
                    method += " (CRTSCTS set FAILED)"
        if assert_dtr_rts or deassert_dtr_rts:
            op = TIOCMBIC if deassert_dtr_rts else TIOCMBIS
            word = "deasserted" if deassert_dtr_rts else "asserted"
            try:
                fcntl.ioctl(fd, op, struct.pack("I", TIOCM_DTR | TIOCM_RTS))
                method += " + DTR/RTS %s" % word
            except OSError:
                method += " (DTR/RTS %s FAILED)" % word
        # `cat` does NOT flush the input queue and does NOT open the port for
        # writing. TCIFLUSH on open can eat the first bytes of an already-
        # transmitting board, so it is kept only in the vtime A/B control.
        if not cat:
            termios.tcflush(fd, termios.TCIFLUSH)
        # Best-effort read-back: the kernel may round a rate the driver dislikes.
        speeds = _apply_termios2_probe(fd)
        if speeds and speeds[0] and speeds[0] != baud:
            method += " (read-back %d, verify with: stty -F %s speed)" % (speeds[0], port)
        elif actual != baud:
            method += " (verify with: stty -F %s speed)" % port
        label = "serial://%s @ %d [%s]" % (port, baud, mode)
        if cat:
            src = CatSerialSource(fd, label, restore=saved)
        else:
            src = SerialSource(fd, label, restore=saved)
        return src, method
    except Exception:
        os.close(fd)
        raise


def _apply_termios2_probe(fd):
    try:
        back = fcntl.ioctl(fd, TCGETS2, bytes(TERMIOS2.size))
        v = TERMIOS2.unpack(back[:TERMIOS2.size])
        return v[24], v[25]
    except (OSError, struct.error):
        return None


def list_serial_ports():
    return sorted(glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*") +
                  glob.glob("/dev/serial/by-id/*"))


def make_source(args):
    if args.source == "serial":
        port = args.port
        if not port:
            # by-id symlinks are aliases of the same devices; only auto-detect
            # on the real device nodes to avoid duplicate matches.
            ports = sorted(glob.glob("/dev/ttyUSB*") + glob.glob("/dev/ttyACM*"))
            if not ports:
                raise RuntimeError("no /dev/ttyUSB* or /dev/ttyACM* found; "
                                   "pass --port explicitly or use --source stdin")
            if len(ports) > 1:
                raise RuntimeError("multiple serial ports found, pass --port: " +
                                   ", ".join(ports))
            port = ports[0]
        src, method = open_serial(port, args.baud,
                                  rtscts=args.rtscts,
                                  assert_dtr_rts=args.assert_dtr_rts,
                                  deassert_dtr_rts=args.deassert_dtr_rts,
                                  mode=args.serial_mode)
        if args.serial_mode == "cat":
            read_desc = ("O_RDONLY (O_RDWR only when modem lines are forced), "
                         "VMIN=1/VTIME=0, dedicated blocking reader thread, "
                         "no TCIFLUSH, no select gate")
        else:
            read_desc = ("O_RDWR, VMIN=0/VTIME=1 (100 ms), TCIFLUSH, "
                         "no select gate [A/B control: still produced 25 s gaps]")
        print("[serial] %s | %s | raw 8N1, %s, no timestamp bytes" %
              (src.label, method, read_desc), file=sys.stderr)
        ms = modem_status(getattr(src, "fd", None))
        print("[serial] modem: %s%s" %
              (ms or "(driver does not report TIOCMGET)",
               "  <- compare with DebugAnalyzer's line state" if ms else ""),
              file=sys.stderr)
        return src
    if args.source == "stdin":
        return FdSource(0, "stdin", eof_on_empty=True)
    if args.source == "tcp":
        if not args.host or not args.tcp_port:
            raise RuntimeError("--source tcp needs --host and --tcp-port")
        src = TcpSource(args.host, args.tcp_port)
        print("[tcp] connected %s" % src.label, file=sys.stderr)
        return src
    if args.source == "file":
        if not args.path:
            raise RuntimeError("--source file needs --path")
        src = FileSource(args.path, follow=not args.no_follow,
                         rate=args.replay_rate)
        print("[file] %s%s" % (src.label,
              " | paced %d B/s" % args.replay_rate if args.replay_rate else ""),
              file=sys.stderr)
        return src
    raise RuntimeError("unknown source: %s" % args.source)


# ---------------------------------------------------------------------------
# Live decoder
# ---------------------------------------------------------------------------

def timestamp_prefix():
    now = datetime.datetime.now()
    return now.strftime("[%Y-%m-%d %H:%M:%S.") + "%03d] " % (now.microsecond // 1000)


class LiveDecoder:
    def __init__(self, args, db):
        self.args = args
        self.db = db
        # Frame integrity diagnostics: every discarded byte run is recorded
        # with its ABSOLUTE offset so the exit [integ] table can name the
        # damaged frames instead of just reporting "discarded=614B".
        # Each run also carries an "anchor": the successfully parsed frame
        # immediately BEFORE it and the first one AFTER it. Bracketing a run
        # with (offset, length, seq, subtype) lets [integ] turn a SeqNo wrap
        # into an exact net-byte-loss figure, which separates "only the header
        # bits flipped" from "a whole block of bytes never reached the host".
        self.discard_runs = []
        self._last_ok_frame = None
        self._pending_anchor = None
        # [salvage] -- damaged frames still carry their payload text on the
        # wire. Remember the `tick=NNN` stamps from clean LIVE lines and from
        # frames whose header was fine but whose payload bytes were corrupted
        # (those get printed as <DIRECT ...> instead of a decoded line). The
        # exit diff names exactly which probe log instants were swallowed.
        self.probe_ticks = set()
        self.damaged_probe_ticks = {}
        recover = getattr(args, "recover_bad_sync", False)
        self.parser = FrameParser(args.ts_bytes, not args.no_check_checksum,
                                  on_discard=self.on_discard,
                                  on_frame=self.on_frame,
                                  recover_bad_sync=recover)
        self.ctx = DecodeContext(db, args)
        self.stats = collections.Counter()
        self.votes = collections.Counter()
        self.pending = []
        self.first_pending = None
        self.frame_no = 0
        self.out_lines = 0
        self.base_fixed = (args.trace_base is not None) or args.no_auto_base
        self.started = time.monotonic()
        # monotonic -> wall 的锚点：只用于把静默起点/恢复时刻标成可读时钟。
        # 全程基于单调时钟，系统时钟被 NTP 拨动也不会让 [burst] 时间戳跳变。
        self.wall_anchor = time.time()
        self.mono_anchor = self.started
        self.last_stats = self.started
        # 日志通道静默检测：区分「按键没触发」与「LOG 一个字节都没来」。
        # 后者会让 RAM 里的计数器继续累加，恢复后心跳吐出的累计值容易被
        # 误读成「刚发生的事件」。
        self.last_byte_mono = self.started
        self.gap_active = False
        self.gap_started = self.started
        self.gap_last_warn = self.started
        self.gap_count = 0
        self.gap_durs = []          # 已闭合静默段的时长（秒）
        self.gap_records = []      # 每段完整账本，收尾做「成簇」判读
        self.gap_start_bytes = 0
        self.gap_start_frames = 0
        self.gap_start_wall = ""
        self.gap_start_it = 0          # 停摆前最后一帧的固件 it（1ms、16 位回绕）
        # 恢复首批常常只是半帧（frames 不涨），此时 last_it 仍是停摆前的值，
        # 直接拿来算 Δit 会得到假的 0。挂起该段，等真正解析出恢复后第一个
        # 完整帧时再回填 it1（见 on_event）。
        self.gap_it_pending = None
        self.gap_repeat = 0.0
        self.last_seq = 0
        self.last_it = 0
        # SeqNo 跳变统计：帧头的 SeqNo 由固件在「发出时」自增，所以跳号 = 固件
        # 已分配序号但主机没收到。这是区分「固件没打印」与「打印了但通道丢了」
        # 的唯一硬指标——checksum 全 0 却持续跳号，说明是整帧被丢，不是线上误码。
        self.lost_frames = 0
        self.seq_break = 0
        self.seq_last = {}
        # 帧去向归因：stats 行的 hidden=N 只说明「有多少帧没渲染成一行」，
        # 不说明它们是什么。开机那 47 秒里 frames=438 却只有 decoded=84，
        # 剩下 354 帧必须点名叫出来，才能判断是不是 BT lowerstack/snoop 洪泛。
        self.attrib = collections.Counter()
        self.attr_bytes = collections.Counter()
        self.attr_sample = {}
        # 内核 UART 错误计数：采样首尾做差，得到本次运行期间真实的
        # frame/overrun/parity/brk/buf_overrun 增量。
        self.source = None
        self.icount_first = None
        self.icount_last = None
        self.out = None
        self.raw = None
        if args.out:
            mode = "a" if args.append else "w"
            self.out = open(args.out, mode, buffering=1, encoding="utf-8")
        if args.save_raw:
            mode = "ab" if args.append else "wb"
            self.raw = open(args.save_raw, mode)
        print("[trace] %s | entries=%d | base=0x%08X | ts-bytes=%d | auto-base=%s" %
              (args.trace, len(db.entries), db.base, args.ts_bytes,
               "off" if self.base_fixed else "on"), file=sys.stderr)
        if 0 < args.gap_warn < 11.0:
            print("[gap] 提示: 阈值 %.1fs 低于探针 10s heartbeat 周期，"
                  "没按键的正常空闲也会反复被告警；建议 --gap-warn 12" %
                  args.gap_warn, file=sys.stderr)

    def wall_at(self, mono):
        """Monotonic timestamp -> HH:MM:SS, for readable [burst] rows."""
        return datetime.datetime.fromtimestamp(
            self.wall_anchor + (mono - self.mono_anchor)).strftime("%H:%M:%S")

    def on_chunk(self, chunk):
        now = time.monotonic()
        was_gap = self.gap_active
        gap_seq, gap_it = self.last_seq, self.last_it   # snapshot: pre-stall frame
        self.stats["bytes"] += len(chunk)
        if chunk:
            self.gap_active = False
            self.last_byte_mono = now
        if self.raw:
            self.raw.write(chunk)
            self.raw.flush()
        for event in self.parser.feed(chunk):
            self.on_event(event)
        # Report the resume AFTER parsing this chunk, so frames= counts what
        # actually arrived (the first post-stall frames are often the backlog).
        # 整段账本也在这里落账：b1/f1 含恢复那一批，才能算出"首批补发量"。
        if chunk and was_gap:
            self.gap_count += 1
            dur = now - self.gap_started
            self.gap_durs.append(dur)
            # 恢复首批常常只有半个帧（bytes 涨了、frames 不涨），这时 last_it
            # 仍是停摆前的值。拿它算 Δit 会得到假的 0，进而误判成「固件时钟
            # 停过 / 查 DLPS」。只有解析出新帧才记 it1，否则挂起等回填。
            has_new_frame = self.frame_no > self.gap_start_frames
            rec = {
                "dur": dur,
                "start": self.gap_started,
                "end": now,
                "b0": self.gap_start_bytes,
                "b1": self.stats["bytes"],
                "f0": self.gap_start_frames,
                "f1": self.frame_no,
                "it0": self.gap_start_it,
                "it1": self.last_it if has_new_frame else None,
                "wall0": self.gap_start_wall,
                "wall1": self.wall_at(now),
                "open": False,
            }
            self.gap_records.append(rec)
            if not has_new_frame:
                self.gap_it_pending = rec
            print("[gap] LOG resumed after %.1fs silent | last frame BEFORE gap "
                  "seq=%d it=%d | bytes=%d frames=%d | 恢复后先到的累计计数器不是实时事件" %
                  (now - self.gap_started, gap_seq, gap_it,
                   self.stats["bytes"], self.frame_no),
                  file=sys.stderr)

    def check_gap(self):
        """Warn when no LOG bytes arrive for --gap-warn seconds.

        Two distinct situations look identical in a decoded log:

          * the firmware really printed nothing (key not pressed, no tick), or
          * the firmware printed but the SDK's log transport stopped draining
            the buffer (bytes never reach the UART).

        Counters such as down_ev / press / release keep growing in RAM during
        the second case, so the heartbeat printed after recovery carries
        cumulative values -- NOT a burst of fresh key presses. The repeating
        warning makes a multi-minute outage obvious instead of one easy-to-miss
        line, and the last seq/it pinpoints where the frame stream stopped.
        """
        threshold = self.args.gap_warn
        if threshold <= 0:
            return
        # last_byte_mono is seeded with `started`, so a capture that never
        # receives a single byte still reports a gap after `threshold`. The
        # old `stats["bytes"] == 0` early-return silently hid exactly that
        # case (a totally dead reader looked perfectly healthy).
        now = time.monotonic()
        if not self.gap_active:
            if now - self.last_byte_mono >= threshold:
                self.gap_active = True
                self.gap_started = self.last_byte_mono
                # 静默开始时把累计量拍下来：整段静默里 bytes/frames 不再增长，
                # 所以这两个值就是「停摆前的最后状态」，收尾时用它算好窗口吞吐
                # 与恢复首批量，判断停摆期帧是否排队补发。
                self.gap_start_bytes = self.stats["bytes"]
                self.gap_start_frames = self.frame_no
                self.gap_start_wall = self.wall_at(self.gap_started)
                self.gap_start_it = self.last_it
                self.gap_last_warn = now
                self.gap_repeat = threshold
                print("[gap] NO LOG BYTES for %.1fs | last frame seq=%d it=%d | "
                      "bytes=%d frames=%d | 后续累计计数器不是实时按键事件" %
                      (now - self.gap_started, self.last_seq, self.last_it,
                       self.stats["bytes"], self.frame_no),
                      file=sys.stderr)
            return
        # 仍在静默：重复间隔退避（N, 2N, 4N… 上限 10s）。固定每 N 秒重复时，
        # 一个只有 10s 心跳节奏的正常固件会每轮刷 4~5 条假警报；退避后同样
        # 的 10s 静默只出 2 条，而真正的几十秒停摆仍会持续露头。
        if now - self.gap_last_warn >= self.gap_repeat:
            self.gap_last_warn = now
            self.gap_repeat = min(self.gap_repeat * 2.0, 10.0)
            print("[gap] still silent for %.1fs | last frame seq=%d it=%d | "
                  "bytes=%d (no growth over the last %.1fs)" %
                  (now - self.gap_started, self.last_seq, self.last_it,
                   self.stats["bytes"], threshold),
                  file=sys.stderr)

    def count_seq_gap(self, sub, cur):
        """Account for SeqNo jumps = frames the firmware numbered but we never got.

        SeqNo is only comparable WITHIN one subtype: the SDK keeps a separate
        uint8 counter per log stream, so comparing a DIRECT seq against a FORMAT
        seq invents losses of ~128 every few frames (measured: it reported 4995
        lost frames after 383 received ones, which is arithmetically impossible).
        A backward jump inside one subtype is a stream restart, not a wrap.
        """
        if not self.args.seq_gap:
            return
        prev = self.seq_last.get(sub)
        self.seq_last[sub] = cur
        if prev is None:
            return
        delta = (cur - prev - 1) & 0xFF
        if delta == 0:
            return
        if delta >= 200 or cur <= prev:
            # Backward/restart: the counter was reset, nothing provably lost.
            self.seq_break += 1
            return
        self.lost_frames += delta

    def on_event(self, event):
        self.frame_no += 1
        status = event[4]
        self.stats[status] += 1
        frame = event[0]
        # frame is None for the "short" event emitted by finish() on a frame
        # left incomplete in the buffer: no header, so nothing to remember.
        if frame is not None:
            it_now = frame_meta(frame)[0]
            self.last_seq = event[1]
            self.last_it = it_now
            # 恢复首批没有完整帧时挂起的那一段，等真正解析出恢复后第一个
            # 帧再回填 it1，避免 Δit=0 被误读成「固件时钟停过」。
            if self.gap_it_pending is not None:
                self.gap_it_pending["it1"] = it_now
                self.gap_it_pending = None
            self.count_seq_gap(event[2], self.last_seq)
        if status != "ok":
            if self.args.verbose:
                print("[warn] frame %d: %s, resynchronising" %
                      (self.frame_no, status), file=sys.stderr)
            return
        if self.base_fixed:
            self.emit(event, self.frame_no)
            return
        self.pending.append((self.frame_no, event))
        if self.first_pending is None:
            self.first_pending = time.monotonic()
        # Only the first word of a FORMAT frame can be a .TRACE address. Voting
        # over every payload word produced a bogus 0x0F000000 on real captures.
        frame = event[0]
        if len(frame) > 7 and frame[7] == 0x10 and len(event[3]) >= 4:
            self.db.vote_into([struct.unpack_from("<I", event[3], 0)[0]], self.votes)
        best = self.votes.most_common(1)[0][1] if self.votes else 0
        if best >= self.args.calibrate_votes or len(self.pending) >= self.args.calibrate_frames:
            self.finalize_calibration("consensus after %d frames" % len(self.pending))

    def check_calibration_timeout(self):
        if self.pending and self.first_pending is not None and \
                time.monotonic() - self.first_pending >= self.args.calibrate_timeout:
            self.finalize_calibration("timeout %.1fs" % self.args.calibrate_timeout)

    def finalize_calibration(self, reason):
        if self.votes:
            base, count = self.votes.most_common(1)[0]
            if 0x08000000 <= base <= 0x0A000000:
                self.db.set_base(base)
                print("[calibrate] .TRACE base = 0x%08X (%d votes, %s)" %
                      (base, count, reason), file=sys.stderr)
            else:
                print("[calibrate] rejected implausible 0x%08X, keeping 0x%08X (%s)" %
                      (base, self.db.base, reason), file=sys.stderr)
        else:
            print("[calibrate] no votes (%s), using 0x%08X" %
                  (reason, self.db.base), file=sys.stderr)
        self.base_fixed = True
        buffered, self.pending = self.pending, []
        for lineno, event in buffered:
            self.emit(event, lineno)
        self.first_pending = None

    def emit(self, event, lineno):
        frame, seq, sub, payload, _ = event
        prefix = "" if self.args.no_timestamp else timestamp_prefix()
        out_no = self.out_lines + 1 if self.args.log_format == "official" else lineno
        line, kind = decode_frame(self.db, frame, seq, sub, payload,
                                  out_no, self.args.hexdump, prefix,
                                  ctx=self.ctx,
                                  log_format=self.args.log_format,
                                  show_undecoded=self.args.show_undecoded,
                                  infer_format=self.args.infer_format,
                                  show_binary=self.args.show_binary)
        self.stats[kind] += 1
        self._note_probe_tick(seq, sub, payload)
        # Name every frame that does not become a rendered line: keyed by
        # (subtype, kind) so "hidden=354" turns into a short, readable table.
        if kind != "decoded":
            key = (sub, kind)
            self.attrib[key] += 1
            self.attr_bytes[key] += len(payload)
            if key not in self.attr_sample:
                self.attr_sample[key] = payload[:16].hex()
        if line is not None:
            self.write_line(line)

    def finish(self):
        for event in self.parser.finish():
            self.on_event(event)
        if self.pending:
            self.finalize_calibration("end of stream")
        for seq, strs in sorted(self.ctx.strings.items()):
            for text in strs:
                prefix = "" if self.args.no_timestamp else timestamp_prefix()
                line = format_line("<str> " + text, self.out_lines + 1, seq, 0, "", prefix,
                                   self.args.log_format)
                self.write_line(line)
                self.stats["orphan-string"] += 1
        self.report_attribution()
        self.report_integrity()
        self.report_bursts()
        self.report(final=True)

    def _note_probe_tick(self, seq, sub, payload):
        """Track probe LIVE instants, including ones inside a damaged frame.

        A frame with a valid header but corrupted payload bytes still parses
        successfully and is rendered as ``<DIRECT 70B ...>`` instead of a probe
        line. Its ``tick=NNN`` is still in there, so it counts as "the firmware
        did print this instant, but the bytes were damaged". Clean LIVE lines
        go into probe_ticks; damaged ones into damaged_probe_ticks.
        """
        if sub != 0x00 or not payload:
            return
        m = re.search(rb"tick=(\d+)", payload)
        if not m:
            return
        tick = int(m.group(1))
        bad = any(c < 32 or c > 126 for c in payload if c not in (9, 10, 13))
        if bad:
            if b"[DBG]" in payload or b"PROBE" in payload:
                self.damaged_probe_ticks[tick] = (seq, bytes(payload))
        elif b"[LIVE]" in payload:
            self.probe_ticks.add(tick)

    def report_salvage(self, classified):
        """Name the probe log instants that damaged frame headers swallowed.

        [integ] prints the raw discarded byte runs. [salvage] goes one step
        further: it reads the ``tick=NNN`` stamps still visible inside those
        runs and diffs them against the ticks that decoded cleanly. That turns
        "some key events went missing" into an explicit list of instants, and
        -- crucially -- separates a REAL no-key-press idle window (no ticks
        anywhere, and the heartbeat's cumulative down_ev/press counters also
        flat) from a burst of on-wire byte corruption (ticks present in the
        damaged bytes, counters advancing).
        """
        salvaged = {}
        for off, data, text, kind, runtime in classified:
            if not runtime:
                continue
            for m in re.finditer(r"tick=(\d+)", text):
                salvaged.setdefault(int(m.group(1)), off)
        damaged = self.damaged_probe_ticks
        bad_ticks = sorted(set(salvaged) | set(damaged))
        if not bad_ticks:
            return
        visible = set(self.probe_ticks)
        # Nearby damaged instants belong to one burst; 6 ticks (~600 ms) apart
        # still counts as the same corruption event on a 2 M link.
        windows = []
        for t in bad_ticks:
            if windows and t - windows[-1][-1] <= 6:
                windows[-1].append(t)
            else:
                windows.append([t])
        print("[salvage] 探针日志抢救: 解码可见 LIVE tick %d 个 | 损坏字节里找回 "
              "%d 个 | 突发损坏窗口 %d 个" %
              (len(visible), len(bad_ticks), len(windows)), file=sys.stderr)
        for w in windows:
            lo, hi = w[0], w[-1]
            # Extend over consecutive clean LIVE ticks so the window covers the
            # whole key hold that the burst interrupted, without inventing a
            # phantom "missing" tick one step outside the damaged range.
            for t in sorted(visible, reverse=True):
                if t == lo - 1:
                    lo = t
            for t in sorted(visible):
                if t == hi + 1:
                    hi = t
            vis = sorted(t for t in visible if lo <= t <= hi)
            got_hdr = [t for t in w if t in salvaged]
            got_body = [t for t in w if t in damaged]
            miss = [t for t in range(lo, hi + 1)
                    if t not in visible and t not in salvaged and t not in damaged]
            print("[salvage] 窗口 tick %d..%d: 正常解码 %d 个 [%s]" %
                  (lo, hi, len(vis), ",".join(map(str, vis)) or "-"),
                  file=sys.stderr)
            if got_hdr:
                print("[salvage]   帧头损坏→被丢弃(文本仍在, 见 [integ]): %s" %
                      ", ".join("%d@%d" % (t, salvaged[t]) for t in got_hdr),
                      file=sys.stderr)
            if got_body:
                print("[salvage]   帧内容损坏→<DIRECT>输出: %s" %
                      ", ".join("%d(seq=%d)" % (t, damaged[t][0])
                                for t in got_body), file=sys.stderr)
            print("[salvage]   连 tick 号都被破坏/未到达: %s" %
                  (",".join(map(str, miss)) or "-"), file=sys.stderr)
        print("[salvage] 找回的 tick 证明固件确实发出了这些日志；缺失的 tick 与损坏"
              "同处一个突发窗口。这是线上字节错误，不是按键未触发，也不是解析层丢帧。",
              file=sys.stderr)

    def on_frame(self, off, frame):
        """FrameParser hook: track the last good frame, and fill in the
        'next' half of the discard anchor as soon as parsing resumes."""
        seq = frame[2] if len(frame) > 2 else 0
        sub = frame[7] if len(frame) > 7 else 0
        self._last_ok_frame = (off, len(frame), seq, sub)
        if self._pending_anchor is not None and self._pending_anchor["next"] is None:
            self._pending_anchor["next"] = self._last_ok_frame
            self._pending_anchor = None

    def on_discard(self, off, data):
        """FrameParser hook: remember every discarded byte run verbatim,
        bracketed by the good frames immediately before/after it."""
        anchor = {"prev": self._last_ok_frame, "next": None}
        self.discard_runs.append((off, bytes(data), anchor))
        self._pending_anchor = anchor

    def report_integrity(self):
        """Name every discarded byte run: BOOT/ROM plaintext vs damaged frames.

        `discarded=612B` in the stats line says HOW MANY bytes were thrown away
        while re-synchronising, not WHAT they were. Runs are printed with their
        absolute offset so they can be re-opened in --save-raw / raw_cat.bin.

        Two distinct upstream failure modes have been observed on this board,
        and the net-byte-loss accounting below tells them apart:
          * 2026-11-30 11:55 -- 6 runtime runs whose frame HEADER flipped but
            whose [DBG][PROBE] payload text survived almost intact. Bytes all
            reached the host; net loss ~ 0. Check uart[frame=...] / 2 M signal.
          * 2026-11-30 13:38 -- one run where seq 254->4 proves 5 LIVE frames
            were emitted, but only the head/tail fragments (114B) arrived:
            ~276B vanished BEFORE the host. Check USB / driver / read latency.
        In both cases the offline replay matches the live stats, so the
        decoder is not to blame.
        """
        if getattr(self.args, "no_integrity", False):
            return
        # A single damaged frame can be dropped in several pieces when a read
        # chunk boundary falls inside it. Merge contiguous runs by absolute
        # offset so the table is chunk-size independent: one-shot and 64 B
        # replay must produce the same rows and the same offsets.
        merged = []
        for off, data, anchor in self.discard_runs:
            if merged and merged[-1][0] + len(merged[-1][1]) == off:
                merged[-1][1] += data
                # Keep the earliest 'prev' and the latest non-None 'next'
                # across all the little pieces of one physical run.
                if merged[-1][2]["prev"] is None:
                    merged[-1][2]["prev"] = anchor["prev"]
                if anchor["next"] is not None:
                    merged[-1][2]["next"] = anchor["next"]
            else:
                merged.append([off, bytearray(data), dict(anchor)])
        runs = [(off, bytes(data), anchor) for off, data, anchor in merged]
        total = sum(len(data) for _, data, _ in runs)
        # BOOT/ROM plaintext lives at the head of the capture (measured: all
        # such runs in raw_cat.bin end at off 1133). Runtime damage is named
        # by probe keywords OR by printable text beyond the boot region. The
        # keyword list includes tail fragments because the [DBG][PROBE] prefix
        # itself is often the part that got corrupted.
        PROBE_KEYS = ("[PROBE]", "[DBG]", "KEYQ", "[KEYS]", "[LIVE]",
                      "pin=", "tick=", "KON", "KOFF", "KSTOP", "DOWN",
                      "instant diff", "NO debounce", "heartbeat", "scan=",
                      "press=", "release=", "bitmap=")
        BOOT_LIMIT = 2048
        classified = []
        run_anchors = []
        for off, data, anchor in runs:
            # Non-printable bytes become '.', so the whole run fits one line
            # and cannot inject control characters into the terminal.
            text = "".join(chr(c) if 32 <= c < 127 else "." for c in data)
            printable = sum(1 for c in data
                            if 32 <= c < 127 or c in (9, 10, 13))
            ratio = printable / len(data) if data else 0.0
            probe = any(k in text for k in PROBE_KEYS)
            if probe or (off >= BOOT_LIMIT and ratio >= 0.8):
                kind, runtime = "帧头损坏(探针日志)", True
            elif off >= BOOT_LIMIT:
                kind, runtime = "运行期损坏残片", True
            else:
                kind, runtime = "BOOT/ROM 明文", False
            classified.append((off, data, text, kind, runtime))
            run_anchors.append(anchor)
        bad = [c for c in classified if c[4]]
        bad_bytes = sum(len(c[1]) for c in bad)
        print("[integ] 帧完整性: discarded=%dB / %d 段 | 运行期帧头损坏/重同步 "
              "%d 段 / %dB | BOOT/ROM 明文 %d 段 / %dB (BOOT 分界 off<%d)" %
              (total, len(runs), len(bad), bad_bytes,
               len(runs) - len(bad), total - bad_bytes, BOOT_LIMIT),
              file=sys.stderr)
        if not runs:
            return
        print("[integ]  #  绝对偏移    长度  分类                完整可打印文本"
              "（非 ASCII 以 . 代替）", file=sys.stderr)
        for i, (off, data, text, kind, runtime) in enumerate(classified, 1):
            print("[integ] %2d  @%-9d  +%-4d  %-20s  %s" %
                  (i, off, len(data), kind, text), file=sys.stderr)
        print("[integ] 说明: 相邻丢弃段已按绝对偏移合并，段数不受读块大小影响；"
              "BOOT/ROM 明文集中在开头 2 KiB 内（本抓包实测最大 off=1133）。",
              file=sys.stderr)
        if self.parser.recovered:
            print("[integ] --recover-bad-sync 已重建 %d 帧（仅 SYNC 单字节损坏可救，"
                  "其余段需上游修复）" % self.parser.recovered, file=sys.stderr)
        if bad:
            offs = ", ".join("@%d+%dB" % (c[0], len(c[1])) for c in bad)
            print("[integ] 需上游修复的运行期损坏段: %s" % offs, file=sys.stderr)
            print("[integ] 上述残片与 raw 离线重放/实时 stats 逐项一致 ⇒ 解析层零责任；"
                  "但残片只代表「到达主机的字节」，是否还有整块字节在上游就没了，"
                  "见下方净字节缺口推算。", file=sys.stderr)
        # --- Net byte-loss accounting -------------------------------------
        # Bracket each runtime run with the good frames immediately before /
        # after it. When both share subtype and length (a steady run of
        # identical DIRECT/LIVE frames), the uint8 SeqNo wrap tells us exactly
        # how many frames the firmware emitted. Compare the bytes that SHOULD
        # occupy that span against the bytes actually received:
        #   net ~ 0 : only header bits flipped, all payload bytes arrived
        #   net > 0 : a whole block of bytes vanished BEFORE reaching the host
        # These are two different root causes and need different fixes.
        for (off, data, text, kind, runtime), anchor in zip(classified, run_anchors):
            if not runtime or len(data) < 32:
                continue
            prev, nxt = anchor["prev"], anchor["next"]
            if not prev or not nxt or prev[3] != nxt[3] or prev[1] != nxt[1]:
                continue
            dseq = (nxt[2] - prev[2]) % 256
            n_mid = dseq - 1          # frames emitted between prev and nxt
            if not (2 <= n_mid <= 32):
                continue
            span = nxt[0] - prev[0]   # prev frame + everything up to nxt
            expect = (n_mid + 1) * prev[1]
            net = expect - span
            print("[integ] 净字节缺口 @%d: seq %d→%d 跨 %d 帧 (subtype=0x%02x, "
                  "帧长 %dB) | 应有 %dB, 实收 %dB ⇒ 净缺 %dB ≈ %.1f 帧" %
                  (off, prev[2], nxt[2], n_mid, prev[3], prev[1],
                   expect, span, net, net / float(prev[1])), file=sys.stderr)
            if net >= prev[1]:
                print("[integ]   ⇒ 整块字节在上游丢失 (USB/驱动/读取层): "
                      "残片只剩首尾，中间帧连文本都没有。优先查 buf_overrun / "
                      "主机读延迟 / 适配器，其次才是链路信号完整性。",
                      file=sys.stderr)
            else:
                print("[integ]   ⇒ 字节基本齐全，属帧头/前导字节位翻转；"
                      "查 uart[frame=...] 与 2 M 链路信号完整性。",
                      file=sys.stderr)
        print("[integ] 读数注意: seq-lost 按 subtype 独立计数，而本板 DIRECT/"
              "FORMAT 共用全局 SeqNo 并双缓冲乱序 ⇒ 含虚报，别照字面当丢帧数；"
              "真实缺口需全局去卷绕 + 乱序窗口估算（工具侧待改）。",
              file=sys.stderr)
        self.report_salvage(classified)

    def report_attribution(self):
        """Break the non-decoded frames down by subtype, so each one gets a name.

        ``hidden=354`` says how many frames produced no output line, not what
        they were. The startup window is the only place this matters: if the
        unnamed frames are all binary/lowerstack traffic, the fix is to mute
        those modules instead of touching the probe. The payload prefix is
        printed so the shape of the traffic is recognisable without a hex dump.
        """
        if self.args.no_attrib or not self.attrib:
            return
        total = sum(self.attrib.values())
        print("[attrib] %d frame(s) produced no decoded line" % total,
              file=sys.stderr)
        print("[attrib] %-24s %-10s %7s %8s  %s" %
              ("subtype", "kind", "frames", "bytes", "first payload[0:16]"),
              file=sys.stderr)
        for (sub, kind), n in self.attrib.most_common(20):
            name = SUBTYPE_NAMES.get(sub, "0x%02x" % sub)
            print("[attrib] 0x%02x %-19s %-10s %7d %8d  %s" %
                  (sub, name[:19], kind, n, self.attr_bytes[(sub, kind)],
                   self.attr_sample.get((sub, kind), "")),
                  file=sys.stderr)

    def report_bursts(self):
        """收尾把整场运行的所有静默段并排列出来，判读「偶发一次」还是「成簇」。

        单看一条 [gap] 恢复行只能知道「刚才断了 20 秒」。要回答"是不是被
        别的日志流周期性挤断"，需要三个量一起看：
          * 段数 + 时长集中度 + 静默占运行时间的比例 -> 是否周期性成簇；
          * 段间「好窗口」的秒数/字节/速率 -> 好窗口是否平稳，有没有洪泛抢占；
          * 恢复瞬间首批字节量 -> 停摆期的帧是排队补发，还是整批丢掉。
        """
        records = list(self.gap_records)
        if self.gap_active and self.stats["bytes"] > 0:
            now = time.monotonic()
            records.append({
                "dur": max(now - self.gap_started, 0.0),
                "start": self.gap_started, "end": now,
                "b0": self.gap_start_bytes, "b1": self.stats["bytes"],
                "f0": self.gap_start_frames, "f1": self.frame_no,
                "it0": self.gap_start_it, "it1": None,  # 未恢复，无从对账
                "wall0": self.gap_start_wall, "wall1": "(未恢复)",
                "open": True,
            })
        if not records:
            return
        durs = sorted(r["dur"] for r in records)
        # 退出时截断的「未闭合段」只有一部分时长，拿它参加集中度判定会
        # 把 max/min 拉大、把周期性误判成时长分散；只看已闭合的完整段。
        cdurs = sorted(r["dur"] for r in records if not r["open"])
        stat_durs = cdurs or durs
        total = sum(durs)
        elapsed = max(time.monotonic() - self.started, 1e-6)
        mid = (stat_durs[len(stat_durs) // 2] if len(stat_durs) % 2 else
               (stat_durs[len(stat_durs) // 2 - 1] +
                stat_durs[len(stat_durs) // 2]) / 2.0)
        nopen = sum(1 for r in records if r["open"])
        print("[burst] 静默成簇汇总 (--gap-warn=%.1fs): %d 段 (未闭合 %d), "
              "累计 %.1fs / 运行 %.1fs = %.1f%%" %
              (self.args.gap_warn, len(records), nopen, total, elapsed,
               100.0 * total / elapsed), file=sys.stderr)
        print("[burst]  #  起点      静默时长   停摆前累计        恢复首批   "
              "段前好窗口(时长/字节/速率)", file=sys.stderr)
        good_rates = []
        for i, r in enumerate(records, 1):
            resume = max(r["b1"] - r["b0"], 0)
            if i == 1:
                good = "— (开机首段)"
            else:
                p = records[i - 2]
                win = r["start"] - p["end"]
                if win <= 1e-6:
                    good = "— (上段恢复后立即静默 / 未恢复)"
                else:
                    gb = max(r["b0"] - p["b1"], 0)
                    good_rates.append(gb / win)
                    good = "%.1fs / %dB / %.1fB/s" % (win, gb, gb / win)
            print("[burst] %2d  %-8s  %7.1fs  bytes=%-7d f=%-5d %7dB  %s" %
                  (i, r["wall0"], r["dur"], r["b0"], r["f0"], resume, good),
                  file=sys.stderr)
        # 固件 it 对账：帧头 it 是 16 位、约 1ms 的固件时钟。静默期间只要固件
        # 在跑，恢复帧的 it 就该比停摆前多出「静默秒数 × 1000」（16 位回绕用
        # 掩码天然处理）。吻合 ⇒ 只是发送侧停摆；明显不符 ⇒ 上电/复位边界
        # （it 换了一套时基）或固件自己停了。这是区分「板子在跑但没发字节」
        # 与「板子重启了」最省事的判据，也能把「开机前等待上电」从故障里剔掉。
        boot_edges = []
        if any(r.get("it0") is not None or r.get("it1") is not None
               for r in records):
            print("[burst] 固件 it 对账 (Δit = 恢复帧 it - 停摆前 it, 16 位回绕; "
                  "it≈开机起算的毫秒)", file=sys.stderr)
            for i, r in enumerate(records, 1):
                it0, it1 = r.get("it0"), r.get("it1")
                if it1 is None:
                    print("[burst]  #%d it %s→? 恢复后未解析出完整帧 ⇒ "
                          "无法对账（不是固件停时钟）" %
                          (i, it0 if it0 is not None else "?"), file=sys.stderr)
                    continue
                if it0 is None:
                    print("[burst]  #%d 缺停摆前 it ⇒ 跳过" % i, file=sys.stderr)
                    continue
                d_it = (it1 - it0) & 0xFFFF
                want = r["dur"] * 1000.0
                ratio_it = d_it / max(want, 1e-6)
                if 0.9 <= ratio_it <= 1.1:
                    tag = "时钟连续 ⇒ 固件一直在跑、只是没发字节"
                elif ratio_it > 2.0:
                    tag = "时基跳变 ⇒ 疑似上电/复位边界（不计入故障）"
                    boot_edges.append(i)
                elif d_it == 0:
                    tag = "恢复帧 it 与停摆前相同 ⇒ 多为半帧/复位首帧，不做时钟停摆结论"
                elif ratio_it < 0.5:
                    tag = "Δit 远小于静默 ⇒ 复位/记账边界，需人工核对（勿直接判 DLPS）"
                else:
                    tag = "Δit 与静默不符 ⇒ 需人工核对是否复位"
                print("[burst]  #%d it %d→%d Δ=%dms vs 静默%dms (x%.2f) | %s" %
                      (i, it0, it1, d_it, int(want), ratio_it, tag),
                      file=sys.stderr)
            if boot_edges:
                fault = [r for j, r in enumerate(records, 1)
                         if j not in boot_edges and not r["open"]]
                fault_total = sum(r["dur"] for r in fault)
                print("[burst] 剔除上电边界后: 有效故障静默 %d 段 / %.1fs / "
                      "占本次抓包 %.1f%%" %
                      (len(fault), fault_total, 100.0 * fault_total / elapsed),
                      file=sys.stderr)
        # 集中度判定同样剔除上电边界段：那只是「等上电」，不是故障时长，
        # 混进来会把 max/min 拉散、把周期性误判成时长分散。
        if boot_edges:
            fault_d = sorted(r["dur"] for j, r in enumerate(records, 1)
                             if j not in boot_edges and not r["open"])
            if fault_d:
                stat_durs = fault_d
                mid = (stat_durs[len(stat_durs) // 2] if len(stat_durs) % 2 else
                       (stat_durs[len(stat_durs) // 2 - 1] +
                        stat_durs[len(stat_durs) // 2]) / 2.0)
        ratio = stat_durs[-1] / max(stat_durs[0], 1e-6)
        n = len(stat_durs)
        if n == 1:
            verdict = "仅 1 段完整静默，还不能判定周期性，建议延长抓包"
        elif n >= 3 and ratio <= 3.0 and total / elapsed >= 0.2:
            verdict = "周期性成簇（段数多 / 时长集中 / 占比高）⇒ 慢性故障，不是开机单次瞬态"
        elif n >= 3:
            verdict = "多次复现（时长分散）⇒ 慢性故障，不是开机单次瞬态"
        else:
            verdict = "仅 2 段完整静默，需更长抓包确认是否周期性"
        # 稳态速率取「非静默时段」的整场平均，比单段好窗口更稳；用它把
        # 恢复首批量换算成「停摆期应发量的百分之几」，直接看出有没有补发。
        resumes = [max(r["b1"] - r["b0"], 0) for r in records if not r["open"]]
        closed = [r for r in records if not r["open"]]
        active_bytes = max(self.stats["bytes"] - sum(resumes), 0)
        steady = active_bytes / max(elapsed - total, 1e-6)
        dur_label = ("有效 %d 段" % len(stat_durs) if boot_edges else
                     "已闭合 %d 段" % len(cdurs))
        print("[burst] 时长(%s) min=%.1f 中位=%.1f max=%.1f | %s" %
              (dur_label, stat_durs[0], mid, stat_durs[-1], verdict),
              file=sys.stderr)
        replay_txt = ", ".join(
            "%d/%dB=%.1f%%" % (resumes[i], int(closed[i]["dur"] * steady),
                                100.0 * resumes[i] /
                                max(closed[i]["dur"] * steady, 1e-6))
            for i in range(len(resumes))) or "n/a"
        print("[burst] 非静默稳态 %.1f B/s | 恢复首批 / 静默应发量 = %s" %
              (steady, replay_txt), file=sys.stderr)
        replays = [resumes[i] / max(closed[i]["dur"] * steady, 1e-6)
                   for i in range(len(resumes))]
        if replays and max(replays) < 0.1:
            note = "补发比全部 <10% ⇒ 停摆期帧整批丢弃、恢复后不补发（不是排队）"
        elif replays:
            note = "补发比偏高 ⇒ 有积压在恢复瞬间吐出，别把累计值当实时事件"
        else:
            note = "无已闭合段，无法判断补发"
        if len(good_rates) >= 2 and min(good_rates) > 0:
            note += " | 好窗口速率波动 x%.1f" % (max(good_rates) / min(good_rates))
        print("[burst] 判读: %s" % note, file=sys.stderr)
        print("[burst] 读数注意: 稳态速率取整场非静默时段均值，后段按住键 LIVE 密集会把它"
              "拉高、补发比被低估；seq-lost 混有 DIRECT/FORMAT 双缓冲乱序与回绕虚报，"
              "只在静默窗内作定性参考，别照字面当丢帧数。", file=sys.stderr)

    def write_line(self, line):
        self.out_lines += 1
        if not self.args.quiet:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        if self.out:
            self.out.write(line + "\n")
            self.out.flush()

    def uart_errors(self):
        """Per-run kernel UART error delta, or None when not a real tty."""
        now = serial_error_counts(getattr(self.source, "fd", None))
        if now is None:
            return None
        if self.icount_first is None:
            self.icount_first = now
            return None
        self.icount_last = now
        return iocount_delta(self.icount_first, now)

    def report(self, final=False):
        now = time.monotonic()
        elapsed = max(now - self.started, 1e-6)
        rate = self.stats["bytes"] / elapsed / 1024.0
        # 帧去向明细。ok 只说明成帧成功，不说明出过一行：--show-binary 关着时
        # binary/lowerstack 帧会算进 hidden，index-miss 帧一行都不出。
        # 「438 帧但只有 84 行」就是靠这一列定位的。
        hidden_kinds = ("bytes", "ok", "decoded", "no-format", "checksum", "short")
        breakdown = ["%s=%d" % (k, v) for k, v in sorted(self.stats.items())
                     if k not in hidden_kinds and v]
        fields = [
            "bytes=%d" % self.stats["bytes"],
            "frames=%d" % self.frame_no,
            "ok=%d" % self.stats["ok"],
            "decoded=%d" % self.stats["decoded"],
            "no-format=%d" % self.stats["no-format"],
            "checksum=%d" % self.stats["checksum"],
            "short=%d" % self.stats["short"],
            "discarded=%dB" % self.parser.discarded,
            "pending=%d" % len(self.pending),
            "%.1fKB/s" % rate,
            "%.1fs" % elapsed,
        ]
        if self.gap_count or self.gap_active:
            gap_total = sum(self.gap_durs)
            if self.gap_active:
                gap_total += max(now - self.gap_started, 0.0)
            fields.append("log-gaps=%d/%.1fs" %
                          (self.gap_count + (1 if self.gap_active else 0), gap_total))
        if self.lost_frames:
            # Per-subtype jumps only. seq-breaks = a subtype's counter restarted
            # (new stream, or a module that renumbers), NOT proven loss.
            fields.append("seq-lost=%d" % self.lost_frames)
        if self.seq_break:
            fields.append("seq-breaks=%d" % self.seq_break)
        if self.parser.recovered:
            fields.append("recovered=%d" % self.parser.recovered)
        # 内核侧串口错误增量。只有在拿到了 tty fd 才有值（file/tcp/selftest 没有）。
        # bufovr=0 而 seq-lost 很大 ⇒ 主机没丢字节，丢在固件/适配器/线上。
        ic = self.uart_errors()
        if ic and (final or any(ic.values())):
            fields.append("uart[frame=%d ovr=%d par=%d brk=%d bufovr=%d]" %
                          (ic["frame"], ic["overrun"], ic["parity"],
                           ic["brk"], ic["buf_overrun"]))
        line = " ".join(fields)
        if breakdown:
            line += " | " + " ".join(breakdown)
        print("[stats%s] %s" % ("" if final else " periodic", line),
              file=sys.stderr)
        self.last_stats = now

    def maybe_report(self):
        if self.args.stats_interval and \
                time.monotonic() - self.last_stats >= self.args.stats_interval:
            self.report()

    def close(self):
        if self.out:
            self.out.close()
            self.out = None
        if self.raw:
            self.raw.close()
            self.raw = None


def build_selftest_stream(db):
    """Synthetic frames built from REAL app.trace entries (no hardware needed)."""
    picked = {}
    for off, text in db.entries:
        if not text.startswith("!"):
            continue
        specs = [m for m in SPEC_RE.finditer(text) if m.group(5) != "%"]
        if len(specs) <= 4 and all(m.group(5) in "diouxX" for m in specs):
            picked.setdefault(len(specs), off)
    chosen = [(off, n) for n, off in sorted(picked.items())[:4]]
    if not chosen:
        raise RuntimeError("no usable printf format strings in the trace file")
    while len(chosen) < 4:          # small trace tables: repeat the last entry
        chosen.append(chosen[-1])

    def frame(off, nargs, seq):
        payload = struct.pack("<I", db.base + off) + b"".join(
            struct.pack("<I", 0x10 + i * 7) for i in range(nargs))
        length = 8 + len(payload) + 2
        head = bytes([SYNC_WORD, length, seq, SYNC_WORD ^ length ^ seq,
                      0, 0, 0x21, 0x10])
        return head + payload + bytes([END_FLG_1, END_FLG_2])

    frames = [frame(off, n, i + 1) for i, (off, n) in enumerate(chosen)]
    bad = bytearray(frames[1])
    bad[3] ^= 0xFF                       # one corrupted checksum
    stream = (b"\x00\x11\x22" + frames[0] + bytes(bad) + frames[1] +
              b"\x55\x66" + frames[2] + frames[3])
    return stream, len(frames)


def run_selftest(args, db):
    """Run the whole live pipeline on a synthetic stream, in 5-byte chunks."""
    stream, nframes = build_selftest_stream(db)
    test_args = copy.copy(args)
    test_args.out = None
    test_args.save_raw = None
    test_args.quiet = False
    test_args.no_timestamp = True
    dec = LiveDecoder(test_args, db)
    src = MemorySource(stream, chunk=5)
    print("[selftest] %d synthetic frames, %d bytes, 5-byte chunks" %
          (nframes, len(stream)), file=sys.stderr)
    while True:
        chunk = src.read(0)
        if chunk == b"":
            break
        if chunk is None:
            continue
        dec.on_chunk(chunk)
        dec.check_calibration_timeout()
    dec.finish()
    dec.close()
    src.close()
    ok = (dec.stats["decoded"] == nframes and dec.stats["checksum"] == 1 and
          dec.stats["no-format"] == 0)
    print("[selftest] decoded=%d checksum=%d no-format=%d -> %s" %
          (dec.stats["decoded"], dec.stats["checksum"],
           dec.stats["no-format"], "PASS" if ok else "FAIL"), file=sys.stderr)
    return 0 if ok else 1


def build_parser():
    ap = argparse.ArgumentParser(
        description="Real-time Realtek LOG UART capture + decode on Linux "
                    "(no dd-then-decode step; replaces the Windows GUI for capture)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Typical use:")[-1])
    ap.add_argument("--trace", help="app.trace / .TRACE format-string table "
                    "(required unless --list-ports)")
    ap.add_argument("--source", choices=("serial", "stdin", "tcp", "file"), default="serial",
                    help="byte source (default: serial)")
    ap.add_argument("--port", help="serial device, e.g. /dev/ttyUSB0 (default: auto-detect)")
    ap.add_argument("--baud", type=int, default=2000000,
                    help="LOG UART baud (default: 2000000, measured on this board)")
    ap.add_argument("--serial-mode", choices=("cat", "vtime"), default="cat",
                    help="serial read model (default: cat). "
                         "cat = cat(1)-equivalent O_RDONLY + VMIN=1/VTIME=0 + "
                         "dedicated blocking reader thread, no TCIFLUSH; the "
                         "2026-11-30 A/B showed ZERO long silences with this "
                         "frontend. vtime = old O_RDWR + VMIN=0/VTIME=1 + "
                         "TCIFLUSH path, kept only as an A/B control (it still "
                         "produced 25 s gaps on the same wire).")
    ap.add_argument("--rtscts", action="store_true",
                    help="enable RTS/CTS hardware flow control (default: off). "
                         "Try this if DebugAnalyzer uses flow control on the same adapter")
    ap.add_argument("--assert-dtr-rts", action="store_true",
                    help="explicitly drive DTR and RTS high on open (default: leave "
                         "the driver's state alone). Use to match a Windows tool that "
                         "gates the board's LOG output on these lines")
    ap.add_argument("--deassert-dtr-rts", action="store_true",
                    help="drive DTR and RTS LOW on open (A/B control for the "
                         "modem-line hypothesis; O_RDWR normally raises both). "
                         "Compare [serial] modem: with DebugAnalyzer's line state")
    ap.add_argument("--list-ports", action="store_true", help="list candidate serial devices and exit")
    ap.add_argument("--selftest", action="store_true",
                    help="run the full live pipeline on synthetic frames (no hardware needed)")
    ap.add_argument("--host", help="TCP source host")
    ap.add_argument("--tcp-port", type=int, help="TCP source port")
    ap.add_argument("--path", help="file source path")
    ap.add_argument("--no-follow", action="store_true",
                    help="file source: stop at EOF instead of waiting for new bytes")
    ap.add_argument("--replay-rate", type=int, default=0,
                    help="file source: pace replay to N bytes/second (0 = as fast as possible)")
    ap.add_argument("--trace-base", type=lambda x: int(x, 0), default=None,
                    help=".TRACE section base (e.g. 0x08800000). Given -> skip live calibration")
    ap.add_argument("--trace-header-size", type=int, default=0,
                    help="skip N header bytes (TRACEADR-style files; default 16 when detected)")
    ap.add_argument("--ts-bytes", type=int, default=0,
                    help="host timestamp bytes appended per frame: 0 for direct UART capture "
                         "(default), 20 only when replaying DebugAnalyzer's own saved .bin")
    ap.add_argument("--no-check-checksum", action="store_true", help="accept frames with bad header XOR")
    ap.add_argument("--no-auto-base", action="store_true",
                    help="do not calibrate .TRACE base; use --trace-base or 0x08800000")
    ap.add_argument("--calibrate-votes", type=int, default=3,
                    help="votes needed to fix .TRACE base while streaming (default: 3)")
    ap.add_argument("--calibrate-frames", type=int, default=12,
                    help="max frames buffered before forcing calibration (default: 12)")
    ap.add_argument("--calibrate-timeout", type=float, default=2.0,
                    help="max seconds to wait for calibration before flushing buffered lines")
    ap.add_argument("--out", help="decoded .log file (line-flushed; default: stdout only)")
    ap.add_argument("--save-raw", help="also save incoming raw bytes verbatim for later cross-check")
    ap.add_argument("--append", action="store_true", help="append to --out/--save-raw instead of truncating")
    ap.add_argument("--quiet", action="store_true", help="do not echo decoded lines to stdout")
    ap.add_argument("--no-timestamp", action="store_true", help="omit host timestamp prefix on each line")
    ap.add_argument("--hexdump", action="store_true", help="dump frame headers to stderr")
    ap.add_argument("--log-format", choices=("text", "official"), default="text",
                    help="text: [time] seq/it columns; official: DebugAnalyzer line layout")
    ap.add_argument("--show-undecoded", action="store_true",
                    help="show FORMAT frames whose format string cannot be resolved "
                         "(structured placeholder incl. %s arguments, not raw hex)")
    ap.add_argument("--show-binary", action="store_true",
                    help="also show BT/HCI snoop and other binary frames (very noisy)")
    ap.add_argument("--no-attrib", action="store_true",
                    help="skip the exit table that names every frame which produced "
                         "no decoded line (subtype/kind/bytes/payload prefix)")
    ap.add_argument("--infer-format", action="store_true",
                    help="HEURISTIC: guess format strings for index frames when a "
                         "unique candidate matches; prefix line with ~")
    ap.add_argument("--verbose", action="store_true", help="warn on every bad frame")
    ap.add_argument("--timeout", type=float, default=0, help="auto-stop after N seconds (0 = forever)")
    ap.add_argument("--max-bytes", type=int, default=0, help="auto-stop after N raw bytes (0 = unlimited)")
    ap.add_argument("--stats-interval", type=float, default=10.0,
                    help="periodic stats to stderr in seconds (0 = only final)")
    ap.add_argument("--gap-warn", type=float, default=12.0,
                    help="warn on stderr when no LOG bytes arrive for N seconds "
                         "(0 = disable; default 12.0). Repeats back off N/2N/4N..10s. "
                         "The probe's unconditional heartbeat is every 10 s, so any "
                         "threshold below ~11 s reports normal 'no key pressed' idle "
                         "windows as gaps; 12 is the safe default.")
    ap.add_argument("--no-seq-gap", dest="seq_gap", action="store_false",
                    help="do not account SeqNo jumps as lost frames (see stats seq-lost)")
    ap.add_argument("--recover-bad-sync", action="store_true",
                    help="HEURISTIC: rebuild frames whose SYNC byte alone was "
                         "corrupted but length/seq/checksum/IC/subtype/payload "
                         "are intact (default: off, diagnosis only). Offline "
                         "replay of raw_cat.bin recovered 1 of 6 damaged PROBE "
                         "frames; see the [integ] exit table.")
    ap.add_argument("--no-integrity", action="store_true",
                    help="skip the [integ] / [salvage] exit tables: [integ] names "
                         "every discarded byte run by absolute offset, length and "
                         "printable text; [salvage] recovers the tick=NNN probe "
                         "instants still visible inside those damaged bytes")
    ap.add_argument("--show-status", action="store_true",
                    help="shortcut: --show-binary --show-undecoded, i.e. print every frame "
                         "so a 'bytes arrived but no line' gap can be attributed")
    return ap


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.show_status:
        args.show_binary = True
        args.show_undecoded = True
    if args.list_ports:
        ports = list_serial_ports()
        print("\n".join(ports) if ports else "(no /dev/ttyUSB* or /dev/ttyACM* found)")
        return 0
    if not args.trace:
        parser.error("--trace is required")
    try:
        db = TraceDB(args.trace, args.trace_base, args.trace_header_size)
        if args.trace_base is not None:
            db.set_base(args.trace_base)
    except OSError as exc:
        print("trace file error: %s" % exc, file=sys.stderr)
        return 2

    if args.selftest:
        return run_selftest(args, db)

    if args.quiet and not args.out:
        print("[warn] --quiet without --out discards all decoded lines", file=sys.stderr)

    try:
        src = make_source(args)
    except PermissionError as exc:
        print("source error: %s (serial port access: sudo usermod -aG dialout $USER "
              "then re-login, or run with sudo)" % exc, file=sys.stderr)
        return 2
    except (OSError, RuntimeError, termios.error) as exc:
        print("source error: %s" % exc, file=sys.stderr)
        return 2

    dec = LiveDecoder(args, db)
    # 串口一打开就把内核计数器取一份基线，收尾时做差。
    dec.source = src
    dec.icount_first = serial_error_counts(getattr(src, "fd", None))
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    print("[live] running; Ctrl-C to stop. start me BEFORE powering the board.",
          file=sys.stderr)
    try:
        while not STOP:
            if args.timeout and time.monotonic() - dec.started >= args.timeout:
                print("[live] timeout reached", file=sys.stderr)
                break
            if args.max_bytes and dec.stats["bytes"] >= args.max_bytes:
                print("[live] max-bytes reached", file=sys.stderr)
                break
            chunk = src.read(0.2)
            if chunk is None:
                dec.maybe_report()
                dec.check_calibration_timeout()
                dec.check_gap()
                continue
            if chunk == b"":
                print("[live] end of stream", file=sys.stderr)
                break
            dec.on_chunk(chunk)
            dec.maybe_report()
            dec.check_calibration_timeout()
            dec.check_gap()
    finally:
        dec.finish()
        dec.close()
        src.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
