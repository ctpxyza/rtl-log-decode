#!/usr/bin/env python3
"""
rtl_log_decode.py - Linux-side decoder prototype for Realtek DebugAnalyzer trace streams.

Purpose (declared use): internal, authorized functional study / interoperability
research on a chip-vendor SDK toolchain. This is a behaviour reconstruction, NOT
a copy of the original program and NOT a source-code recovery.

Evidence basis (all local, static):
  * DebugAnalyzer_v4.1.12.1/LogDecodeCoreLib.dll .NET metadata (dnfile + dncil IL):
      LogFormat.SYNC_WORD=0x7E, VERSION_INDICATOR=0xFE, END_FLG_1=0x0A,
      END_FLG_2=0x0D, TS_LEN=20; byte offsets sync=0, length=1, seq=2,
      checksum=3, type/ver=6, subtype=7; LogSubType.STFormat=0x10.
      LogFrameCollector.CollectPacket IL: checksum = XOR of sync ^ length ^ seq,
      frame ends when the received byte count equals the length byte, optional
      20-byte host timestamp follows the frame.
      FormatStringMgr.LoadFormatString IL: trace file spans [startAddr, endAddr];
      the file is loaded into an array indexed (addr - startAddr).
  * SDK inc/platform/trace.h: DBG_BUFFER_INTERNAL passes (uint32_t)format (an
      address in the .TRACE section) plus varargs; COMBINE_TRACE_INFO packs
      type<<24 | subtype<<16 | module<<8 | level.
  * app/opener/app.ld: App.trace 0x08800000 { *(.TRACE*) } -> default .TRACE base.
  * app/opener/bin/app.trace: NUL-terminated, 4-byte-aligned printf format
      strings ("!**..." / "!!!...").
  * Debug Analyzer User Guide EN.pdf + CommandLineUserGuide.md: raw .bin -> .log
      offline decoding, -ts must be off for third-party captured raw data.

RUNTIME-VALIDATED against DebugAnalyzer's own raw .bin + .log pair
(COM21_2026-11-25_19-00-40, 31809 B raw / 51-line log): 46/46 plaintext
log lines reproduced byte-for-byte in the text column. Confirmed lay-out:
  * file starts with 6-byte magic 01 0c 01 04 7e fe; each frame is followed by
    a 20-byte ASCII PC timestamp like b' 11-25#19:01:04.860('.
  * header bytes 4-5 = internal time (uint16 LE; official column 35127=0x8937),
    byte 6 = 0x21 (ICType.RTLBee2) / 0xF9 (LOWERSTACK_LOG_BYTE), byte 7 = subtype.
  * SUBTYPE_DIRECT(0x00) and SUBTYPE_STRING(0x40) payloads are plain ASCII.
    STRING frames are %s arguments for the FORMAT frame with the same SeqNo
    (ReplaceStringParameters IL matches on SeqNo); their arg word is 0xDADADADA.
  * SUBTYPE_FORMAT(0x10) payload = [u32 log_str_index][u8 param_num][u32 args...].
    DebugAnalyzer maps the index to a format string using vendor index headers
    (Log1.h / Patch.h / ROM.trace / Platform.trace / Upperstack.trace ...), see
    default.ini + FormatStringV3.s_dictTraceRange. Those files are NOT shipped
    with this SDK/tool bundle, so index-mode frames cannot be decoded exactly;
    DebugAnalyzer hides them too (isShowUndecodedData=False), which is why its
    .log contains only the 46 DIRECT lines.
  * remaining subtypes are BT/HCI snoop / binary data, not text logs.

REMAINING INFERENCE: vararg width (4-byte LE) and the 16-byte TRACEADR header
layout; the optional --infer-format heuristic is NOT authoritative.

Usage:
  # DebugAnalyzer's own saved .bin (has 20-byte PC timestamps per frame)
  python3 rtl_log_decode.py --raw COM21_xxx.bin --trace app.trace \
      --ts-bytes 20 --log-format official --out decoded.log

  # direct UART raw capture (no timestamps) -- Linux dd / live_raw.bin
  python3 rtl_log_decode.py --raw trace_raw.bin --trace app.trace --out decoded.log \
      --show-undecoded      # show unresolved FORMAT frames with their %s args

  # stdin / live-ish pipeline
  dd if=/dev/ttyUSB0 bs=4096 | python3 rtl_log_decode.py --raw - --trace app.trace

  # REAL-TIME capture + decode (no intermediate dd step) -> rtl_log_live.py
  python3 rtl_log_live.py --source serial --port /dev/ttyUSB0 --baud 2000000 \
      --trace app/opener/bin/app.trace --out live.log --save-raw live_raw.bin

  # inspect the format-string table and self-test the reconstruction
  python3 rtl_log_decode.py --trace app.trace --dump-trace
  python3 rtl_log_decode.py --trace app.trace --selftest

FrameParser / TraceDB / decode_frame are the shared core used by rtl_log_live.py.
No third-party dependencies (Python 3.8+).
"""

import argparse
import collections
import re
import struct
import sys
import time

SYNC_WORD = 0x7E
VERSION_INDICATOR = 0xFE
END_FLG_1 = 0x0A
END_FLG_2 = 0x0D
TS_LEN = 20
MIN_LEN = 8
MAX_PARAM = 20
DEFAULT_BASE = 0x08800000

# printf-style specifiers seen in app.trace (%d, %x, %s, ...). Long/LL modifiers
# are tolerated; the argument is still consumed as one 32-bit word.
SPEC_RE = re.compile(r"%([-+ #0]*)(\d*|\*)?(?:\.(\d+|\*))?(hh|ll|l|h|z|j|t|L)?([diouxXeEfgGaAcspn%])")

# LogSubType constants read from LogDecodeCoreLib.dll IL, cross-checked with
# SDK inc/platform/trace.h L90-109. 0x2c/0x2e are lowerstack-specific values.
SUBTYPE_NAMES = {
    0x00: "DIRECT", 0x10: "FORMAT", 0x11: "DOWN_MSG", 0x12: "UP_MSG",
    0x13: "DATA_TRANS_CMD", 0x14: "DATA_TRANS_EVT", 0x15: "LOWERSTACK",
    0x20: "DOWN_SNOOP", 0x24: "START_SNOOP", 0x28: "UP_SNOOP",
    0x30: "BDADDR", 0x40: "STRING", 0x50: "BINARY",
    0x60: "PATCH_INDEX", 0x61: "STACK_INDEX", 0x80: "DOUBLE",
}
LOWERSTACK_MARKER = 0xF9     # LogFormat.LOWERSTACK_LOG_BYTE
PLACEHOLDER_WORD = 0xDADADADA  # %s argument sent as a separate STRING frame


def frame_meta(frame):
    """Decode the 8-byte header extension.

    Verified against DebugAnalyzer's own raw .bin + .log pair:
      bytes 4-5 = internal time (uint16 LE; official log column "35127" = 0x8937)
      byte  6   = 0x21 (ICType.RTLBee2) or 0xF9 (LOWERSTACK_LOG_BYTE)
      byte  7   = LogSubType
    """
    it = frame[4] | (frame[5] << 8) if len(frame) > 5 else 0
    ic = frame[6] if len(frame) > 6 else 0
    sub = frame[7] if len(frame) > 7 else 0
    return it, ic, sub


def ascii_payload(buf):
    """Return the whole payload as ASCII text, or None if it is binary."""
    if not buf:
        return None
    if all(32 <= c < 127 or c in (9, 10, 13) for c in buf):
        return buf.decode("ascii", "replace")
    return None


def pc_timestamp(raw20):
    """DebugAnalyzer appends 20 ASCII bytes: b' 11-25#19:01:04.860('."""
    if not raw20:
        return ""
    m = re.search(rb"\d\d-\d\d#\d\d:\d\d:\d\d\.\d{3}", raw20)
    return m.group(0).decode("ascii") if m else ""


def _opt(args, name, default):
    return getattr(args, name, default) if args is not None else default


class TraceDB:
    """Format-string table: byte offset in .TRACE section -> printf format."""

    def __init__(self, path, base=None, header_size=0):
        with open(path, "rb") as fh:
            self.raw = fh.read()
        self.has_header = self.raw[:8] == b"TRACEADR"
        if header_size:
            self.body = self.raw[header_size:]
        elif self.has_header:
            # loadTraceAddress IL reads 16 bytes and checks "TRACEADR".
            # The exact header fields are unknown -> conservative skip, overridable.
            self.body = self.raw[16:]
        else:
            self.body = self.raw
        self.base = DEFAULT_BASE if base is None else base
        self._cache = {}
        self.entries = self._index_entries()

    def _index_entries(self):
        out = []
        off = 0
        while off < len(self.body):
            end = self.body.find(b"\x00", off)
            if end < 0:
                end = len(self.body)
            chunk = self.body[off:end]
            if chunk:
                out.append((off, chunk.decode("utf-8", "replace")))
            off = end + 1
        return out

    def set_base(self, base):
        self.base = base
        self._cache.clear()

    def lookup(self, addr):
        off = addr - self.base
        if off < 0 or off >= len(self.body):
            return None
        if off in self._cache:
            return self._cache[off]
        end = self.body.find(b"\x00", off)
        if end < 0:
            end = len(self.body)
        text = self.body[off:end].decode("utf-8", "replace")
        self._cache[off] = text
        return text

    def format_at(self, addr):
        """Return a plausible format string, or None if the address is not a table start."""
        text = self.lookup(addr)
        if not text:
            return None
        # Realtek format strings carry a level/module marker prefix.
        if not text.startswith("!"):
            return None
        return text

    def vote_into(self, words, votes):
        """Accumulate .TRACE base candidates from observed 32-bit words.

        For every word w and every known format offset e, w - e is a candidate
        base. The correct base gets a vote from every frame; noise does not
        cluster. Only 64 KiB-aligned candidates are considered. Incremental so
        the live decoder can calibrate while frames are still arriving.
        """
        offsets = [off for off, _ in self.entries]
        for w in words:
            for e in offsets:
                cand = w - e
                if 0 < cand < 0x100000000 and cand % 0x10000 == 0:
                    votes[cand] += 1
        return votes

    def calibrate(self, words):
        """Derive the .TRACE base from a batch of observed payload words."""
        votes = self.vote_into(words, collections.Counter())
        if not votes:
            return None, 0
        base, count = votes.most_common(1)[0]
        return base, count


class FrameParser:
    """Incremental byte-level state machine mirroring LogFrameCollector.CollectPacket IL.

    feed() accepts arbitrarily sized chunks, including chunks that split a frame
    header mid-byte-stream; complete events are returned immediately, so the
    same logic serves both offline files and the live capture tool.

    Event tuple: (frame_bytes, seq, subtype, payload, status)
    status: "ok" | "checksum" | "short"
    """
    SYNC = bytes([SYNC_WORD])
    END = bytes([END_FLG_1, END_FLG_2])

    def __init__(self, ts_bytes=0, strict_checksum=True, min_len=MIN_LEN,
                 on_discard=None, recover_bad_sync=False, on_frame=None):
        self.ts_bytes = ts_bytes
        self.strict_checksum = strict_checksum
        self.min_len = min_len
        self.buf = bytearray()
        self.skip = 0            # remaining host-timestamp bytes to discard
        self.discarded = 0       # bytes dropped while hunting for sync
        self.stream_pos = 0      # absolute offset of the next byte to be fed
        # Optional live-diagnostics hooks. All default to off so the offline
        # decoder and the selftest keep byte-for-byte identical behaviour.
        #   on_discard(off, data) -> called with the ABSOLUTE byte offset and
        #                       the exact byte run thrown away while
        #                       re-synchronising (ROM plain text, or a PROBE
        #                       frame whose header got corrupted on the wire).
        #   on_frame(off, frame) -> called for every successfully parsed frame
        #                       with its ABSOLUTE start offset. Lets the live
        #                       tool bracket a discard run with the frames
        #                       immediately before/after it, so a SeqNo wrap
        #                       can be turned into an exact byte-loss figure.
        #   recover_bad_sync  -> if the sync byte itself was damaged on the
        #                       wire but length/seq/checksum/IC/subtype are
        #                       intact, rebuild the frame instead of dropping it.
        self.on_discard = on_discard
        self.on_frame = on_frame
        self.recover_bad_sync = recover_bad_sync
        self.recovered = 0      # frames rebuilt from a damaged sync byte

    def _note_discard(self, data):
        if not data:
            return
        # buf[0] is at stream_pos - len(buf): every earlier byte has already
        # been consumed (as a frame or an earlier discard). This gives the
        # diagnostic table a stable offset into the ORIGINAL capture, so a
        # damaged run can be re-found in --save-raw / raw_cat.bin with hexdump.
        start = self.stream_pos - len(self.buf)
        self.discarded += len(data)
        if self.on_discard is not None:
            self.on_discard(start, bytes(data))

    def _bad_sync_header(self, buf):
        """True when buf[0] is a corrupted SYNC but buf[1:] is a valid header.

        Only the 8-byte header is validated here; the payload may still be
        incomplete (a frame split across read chunks). _drain() waits for the
        remaining `length` bytes before rebuilding, so this check must NOT
        require len(buf) >= length.
        """
        if len(buf) < 8:
            return False
        length, seq, checksum = buf[1], buf[2], buf[3]
        if not (self.min_len + 4 <= length <= 120):
            return False
        if checksum != (SYNC_WORD ^ length ^ seq):
            return False
        if buf[6] not in (0x21, LOWERSTACK_MARKER):
            return False
        sub = buf[7]
        allowed = (0x00, 0x10, 0x11, 0x12, 0x24, 0x2c, 0x2e, 0x30,
                   0x40, 0x50, 0x60, 0x80, 0xd0, 0xf7)
        if sub not in allowed:
            return False
        # Only judge the payload bytes we already have; the rest arrives later.
        payload = buf[8:min(length, len(buf))]
        if sub in (0x00, 0x40) and payload:
            printable = sum(1 for c in payload
                            if 32 <= c < 127 or c in (9, 10, 13))
            return printable * 10 >= len(payload) * 9
        return True

    def feed(self, data):
        if data:
            self.stream_pos += len(data)
            self.buf.extend(data)
        return list(self._drain())

    def finish(self):
        """Signal end-of-stream; report a frame left incomplete in the buffer."""
        events = list(self._drain())
        buf = self.buf
        if len(buf) >= 4 and buf[0] == SYNC_WORD:
            length, seq, checksum = buf[1], buf[2], buf[3]
            expected = SYNC_WORD ^ length ^ seq
            if length >= self.min_len and len(buf) < length and (
                    not self.strict_checksum or checksum == expected):
                events.append((None, seq, None, b"", "short"))
        return events

    def _drain(self):
        buf = self.buf
        while True:
            if self.skip:
                n = min(self.skip, len(buf))
                del buf[:n]
                self.skip -= n
                if self.skip:
                    return
            if not buf:
                return
            if buf[0] != SYNC_WORD:
                # A single-byte wire error can corrupt just the SYNC byte while
                # leaving length/seq/checksum/IC/subtype intact. Rebuild that
                # frame instead of throwing the whole PROBE line away. A frame
                # split across read chunks must NOT be discarded here: wait for
                # the full 8-byte header (and then the rest of `length`) first,
                # otherwise a chunk boundary silently destroys the recovery.
                if self.recover_bad_sync:
                    if len(buf) < 8:
                        return
                    if self._bad_sync_header(buf):
                        length, seq = buf[1], buf[2]
                        if len(buf) < length:
                            return
                        frame_off = self.stream_pos - len(buf)
                        frame = bytes([SYNC_WORD]) + bytes(buf[1:length])
                        del buf[:length]
                        self.recovered += 1
                        self.skip = self.ts_bytes
                        subtype = frame[7] if len(frame) > 7 else 0
                        payload = frame[8:]
                        if payload.endswith(self.END):
                            payload = payload[:-2]
                        if self.on_frame is not None:
                            self.on_frame(frame_off, frame)
                        yield frame, seq, subtype, payload, "ok"
                        continue
                idx = buf.find(self.SYNC)
                if idx < 0:
                    self._note_discard(bytes(buf))
                    buf.clear()
                    return
                self._note_discard(bytes(buf[:idx]))
                del buf[:idx]
                continue
            if len(buf) < 4:      # need the whole header before deciding
                return
            length, seq, checksum = buf[1], buf[2], buf[3]
            if length < self.min_len:
                self._note_discard(bytes(buf[:1]))
                del buf[0]
                continue
            expected = SYNC_WORD ^ length ^ seq
            if self.strict_checksum and checksum != expected:
                yield None, seq, None, b"", "checksum"
                self._note_discard(bytes(buf[:1]))
                del buf[0]
                continue
            if len(buf) < length:  # frame not complete yet -> wait for more bytes
                return
            frame_off = self.stream_pos - len(buf)
            frame = bytes(buf[:length])
            del buf[:length]
            self.skip = self.ts_bytes
            # offsets from LogFormat: type/ver=6, subtype=7
            subtype = frame[7] if len(frame) > 7 else 0
            payload = frame[8:]
            if payload.endswith(self.END):
                payload = payload[:-2]
            if self.on_frame is not None:
                self.on_frame(frame_off, frame)
            yield frame, seq, subtype, payload, "ok"


def parse_frames(data, ts_bytes=0, strict_checksum=True, min_len=MIN_LEN):
    """Offline convenience wrapper around FrameParser (same output as before)."""
    parser = FrameParser(ts_bytes, strict_checksum, min_len)
    return parser.feed(data) + parser.finish()


def words_le(buf, step=1):
    for off in range(0, max(0, len(buf) - 3), step):
        yield off, struct.unpack_from("<I", buf, off)[0]


def find_format(db, payload):
    """Locate the .TRACE format address in the payload.

    INFERENCE: the address is a 4-byte little-endian word somewhere in the
    payload; we accept the first word whose lookup yields a '!'-prefixed format
    string. Both 4-byte-aligned and unaligned positions are tried.
    """
    for off, word in words_le(payload, 4):
        fmt = db.format_at(word)
        if fmt:
            return off, word, fmt
    for off, word in words_le(payload, 1):
        fmt = db.format_at(word)
        if fmt:
            return off, word, fmt
    return None, None, None


def expand(fmt, payload, off_after_addr, db):
    """Expand a printf-style format using 4-byte little-endian varargs.

    INFERENCE: each vararg occupies one 32-bit word; %s values that point into
    the trace table are resolved as strings, otherwise shown as <str:0x..>.
    """
    out = []
    pos = 0
    arg_pos = off_after_addr + 4
    arg_index = 0

    def next_arg():
        nonlocal arg_pos, arg_index
        if arg_index >= MAX_PARAM or arg_pos + 4 > len(payload):
            return None
        val = struct.unpack_from("<I", payload, arg_pos)[0]
        arg_pos += 4
        arg_index += 1
        return val

    for m in SPEC_RE.finditer(fmt):
        out.append(fmt[pos:m.start()])
        flags, width, precision, length_mod, conv = m.groups()
        pos = m.end()
        if conv == "%":
            out.append("%")
            continue
        val = next_arg()
        if val is None:
            out.append("<?>")
            continue
        spec = "%" + (flags or "") + (width or "") + (("." + precision) if precision else "") + conv
        if conv == "s":
            text = db.lookup(val)
            if text is None and 0 <= val < len(payload) and payload[val:val + 1] not in (b"\x00", b""):
                end = payload.find(b"\x00", val)
                text = payload[val:end if end >= 0 else len(payload)].decode("utf-8", "replace")
            out.append(text if text else "<str:0x%08x>" % val)
        elif conv in "di":
            signed = val if val < 0x80000000 else val - 0x100000000
            try:
                out.append(spec % signed)
            except (TypeError, ValueError):
                out.append(str(signed))
        elif conv in "uxXoct":
            try:
                out.append(spec % val)
            except (TypeError, ValueError):
                out.append(str(val))
        elif conv == "c":
            out.append(chr(val & 0xFF))
        elif conv in "fFeEgGaA":
            out.append("<float:0x%08x>" % val)
        else:
            out.append("<arg:0x%08x>" % val)
    out.append(fmt[pos:])
    return "".join(out), arg_index


class DecodeContext:
    """Stream-level state: STRING frames are %s arguments for the FORMAT frame
    that carries the same SeqNo (confirmed by ReplaceStringParameters IL)."""

    def __init__(self, db, args=None):
        self.db = db
        self.args = args
        self.strings = collections.defaultdict(list)
        self.index_cache = {}

    def add_string(self, seq, text):
        self.strings[seq].append(text)
        if len(self.strings) > 512:          # bound memory on long live runs
            self.strings.pop(next(iter(self.strings)))

    def take_strings(self, seq):
        return self.strings.pop(seq, [])

    def format_for_index(self, index, nargs, nstrings, infer=False):
        """Optional HEURISTIC. Exact lookup requires the vendor index headers
        (Log1.h / Patch.h / ROM.trace ...), which are not part of this SDK drop.
        Only accepts a uniquely matching format string; otherwise returns None.
        """
        if not infer:
            return None, False
        if index in self.index_cache:
            return self.index_cache[index]
        candidates = []
        for off, text in self.db.entries:
            specs = [m for m in SPEC_RE.finditer(text) if m.group(5) != "%"]
            if len(specs) == nargs and sum(1 for m in specs if m.group(5) == "s") == nstrings:
                candidates.append(text)
        if len(candidates) == 1:
            self.index_cache[index] = (candidates[0], True)
            return candidates[0], True
        return None, False


def expand_index(fmt, values, strings, db):
    """Expand an index-mode FORMAT frame: %s comes from companion STRING frames."""
    out, pos, vi, si = [], 0, 0, 0
    for m in SPEC_RE.finditer(fmt):
        flags, width, precision, length_mod, conv = m.groups()
        out.append(fmt[pos:m.start()])
        pos = m.end()
        if conv == "%":
            out.append("%")
            continue
        val = values[vi] if vi < len(values) else None
        vi += 1
        spec = "%" + (flags or "") + (width or "") + (("." + precision) if precision else "") + conv
        if conv == "s":
            if si < len(strings):
                out.append(strings[si])
                si += 1
            elif val is not None:
                text = db.lookup(val)
                out.append(text if text else "<str:0x%08x>" % val)
            else:
                out.append("<str?>")
            continue
        if val is None:
            out.append("<?>")
            continue
        if conv in "di":
            signed = val if val < 0x80000000 else val - 0x100000000
            try:
                out.append(spec % signed)
            except (TypeError, ValueError):
                out.append(str(signed))
        elif conv in "uxXoct":
            try:
                out.append(spec % val)
            except (TypeError, ValueError):
                out.append(str(val))
        elif conv == "c":
            out.append(chr(val & 0xFF))
        elif conv in "fFeEgGaA":
            out.append("<float:0x%08x>" % val)
        else:
            out.append("<arg:0x%08x>" % val)
    out.append(fmt[pos:])
    return "".join(out)


def format_line(text, lineno=0, seq=0, it=0, pc_ts="", prefix="", log_format="text"):
    if log_format == "official":
        # matches DebugAnalyzer: " 0000004  11-25#19:01:04.860  000 35127 text"
        return " %07d  %s  %03d %05d %s" % (lineno, pc_ts, seq & 0xFF, it, text)
    head = prefix if prefix else "[%s] " % (pc_ts or time.strftime("%H:%M:%S"))
    return "%sseq=%3d it=%5d  %s" % (head, seq, it, text)


def attach_pc_timestamps(data, frames, ts_bytes):
    """Map each frame to the 20-byte PC timestamp DebugAnalyzer appended."""
    out = [""] * len(frames)
    if not ts_bytes:
        return out
    pos = 0
    for i, (frame, seq, sub, payload, status) in enumerate(frames):
        if status != "ok" or not frame:
            continue
        idx = data.find(frame, pos)
        if idx < 0:
            continue
        out[i] = pc_timestamp(data[idx + len(frame): idx + len(frame) + ts_bytes])
        pos = idx + len(frame) + ts_bytes
    return out


def decode_frame(db, frame, seq, sub, payload, lineno=0, hexdump=False, prefix="",
                 ctx=None, pc_ts="", log_format="text", show_undecoded=False,
                 infer_format=False, show_binary=False):
    """Decode one complete frame. Returns (line|None, status).

    Status: decoded | string | index-miss | hidden | no-format.
    None means "no output line" (buffered %s argument, or hidden binary frame).
    Shared by offline decoding and rtl_log_live.py.
    """
    if ctx is None:
        ctx = DecodeContext(db)
    it, ic, _ = frame_meta(frame)
    if hexdump:
        print("[frame %06d] len=%d seq=%d it=%d ic=0x%02x sub=0x%02x raw=%s" %
              (lineno, len(frame), seq, it, ic, sub,
               frame[:min(len(frame), 32)].hex()), file=sys.stderr)

    def mk(text, kind):
        return format_line(text, lineno, seq, it, pc_ts, prefix, log_format), kind

    # SUBTYPE_STRING: plain ASCII, buffered as a %s argument for same SeqNo.
    if sub == 0x40:
        text = ascii_payload(payload)
        if text is not None:
            ctx.add_string(seq, text)
            return None, "string"

    # SUBTYPE_DIRECT: the payload IS the complete log line (ROM/boot messages).
    if sub == 0x00:
        text = ascii_payload(payload)
        if text is not None:
            return mk(text, "decoded")

    # SUBTYPE_FORMAT: [u32 log_str_index][u8 param_num][u32 args...]
    if sub == 0x10 and len(payload) >= 4:
        word = struct.unpack_from("<I", payload, 0)[0]
        fmt = db.format_at(word)          # legacy absolute .TRACE address mode
        if fmt:
            text, used = expand(fmt, payload, 0, db)
            return mk(text, "decoded")
        nargs = payload[4] if len(payload) > 4 else 0
        rest = payload[5:] if nargs else b""
        count = min(nargs, len(rest) // 4)
        values = [struct.unpack_from("<I", rest, i * 4)[0] for i in range(count)]
        strings = ctx.take_strings(seq)
        fmt2, inferred = ctx.format_for_index(word, count or nargs, len(strings), infer_format)
        if fmt2:
            text = expand_index(fmt2, values, strings, db)
            return mk(("~" if inferred else "") + text, "decoded")
        if not show_undecoded:
            return None, "index-miss"
        return mk("<fmt idx=0x%08x n=%d args=[%s] str=[%s]>" %
                  (word, count, ", ".join("0x%08x" % v for v in values),
                   ", ".join(strings)), "index-miss")

    # Lowerstack / snoop / BDADDR / binary / index frames are not text logs.
    if not show_binary:
        return None, "hidden"
    readable = ascii_payload(payload)
    body = readable if readable is not None else payload[:24].hex() + ("..." if len(payload) > 24 else "")
    return mk("<%s %dB %s>" % (SUBTYPE_NAMES.get(sub, "0x%02x" % sub), len(payload), body), "hidden")


def decode_stream(args, db, data):
    frames = parse_frames(data, args.ts_bytes, not args.no_check_checksum)
    if args.auto_base and args.trace_base is None:
        # Only the first word of a FORMAT frame can be a .TRACE address. Voting
        # over every payload word (old behaviour) selected a bogus 0x0F000000.
        sample = []
        for frame, seq, sub, payload, status in frames[:200]:
            if status == "ok" and frame and len(frame) > 7 and frame[7] == 0x10 and len(payload) >= 4:
                sample.append(struct.unpack_from("<I", payload, 0)[0])
        base, votes = db.calibrate(sample)
        if base and votes >= 3 and 0x08000000 <= base <= 0x0A000000:
            db.set_base(base)
            print("[calibrate] .TRACE base = 0x%08X (%d votes)" % (base, votes), file=sys.stderr)
        else:
            print("[calibrate] no reliable base from FORMAT frames, keeping 0x%08X" %
                  db.base, file=sys.stderr)

    ctx = DecodeContext(db, args)
    ts_list = attach_pc_timestamps(data, frames, args.ts_bytes)
    log_format = _opt(args, "log_format", "text")
    show_undecoded = _opt(args, "show_undecoded", False)
    show_binary = _opt(args, "show_binary", False)
    infer = _opt(args, "infer_format", False)
    stats = collections.Counter()
    lines = []
    for lineno, (frame, seq, sub, payload, status) in enumerate(frames, 1):
        stats[status] += 1
        if status != "ok":
            continue
        out_no = len(lines) + 1 if log_format == "official" else lineno
        line, kind = decode_frame(db, frame, seq, sub, payload, out_no, args.hexdump,
                                  "", ctx, ts_list[lineno - 1], log_format,
                                  show_undecoded, infer, show_binary)
        stats[kind] += 1
        if line is not None:
            lines.append(line)
    for seq, strs in sorted(ctx.strings.items()):
        for text in strs:
            lines.append(format_line("<str> " + text, len(lines) + 1, seq, 0,
                                     "", "", log_format))
            stats["orphan-string"] += 1
    return lines, stats


def selftest(db):
    """Build a synthetic frame from a real app.trace entry and verify the loop."""
    target = None
    for off, text in db.entries:
        if text.count("%d") >= 2 and text.startswith("!"):
            target = (off, text)
            break
    if target is None:
        print("selftest: no suitable 2-argument format string in trace", file=sys.stderr)
        return 1
    off, fmt = target
    addr = db.base + off
    n_args = sum(1 for m in SPEC_RE.finditer(fmt) if m.group(5) != "%")
    args = [17, 42] + [0x100 + i for i in range(2, n_args)]
    args = args[:n_args]
    payload = struct.pack("<I", addr) + b"".join(struct.pack("<I", a) for a in args)
    length = 8 + len(payload) + 2
    seq = 7
    head = bytes([SYNC_WORD, length, seq, SYNC_WORD ^ length ^ seq, 0x21, 0x00, 0x21, 0x10])
    frame = head + payload + bytes([END_FLG_1, END_FLG_2])
    frames = list(parse_frames(frame))
    assert len(frames) == 1 and frames[0][4] == "ok", "frame state machine failed"
    got = find_format(db, frames[0][3])
    assert got[2] == fmt, "format address lookup failed"
    expanded, used = expand(fmt, frames[0][3], got[0], db)
    print("selftest trace      :", db.base, "+", off, "-> 0x%08X" % addr)
    print("selftest format     :", fmt)
    print("selftest frame      :", frame.hex())
    print("selftest decoded    :", expanded)
    print("selftest args used  :", used)
    ok = ("17" in expanded and "42" in expanded)
    print("selftest result     :", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Linux decoder prototype for Realtek DebugAnalyzer raw .bin traces")
    ap.add_argument("--raw", help="raw .bin capture, or - for stdin")
    ap.add_argument("--trace", required=True, help="app.trace / .TRACE format-string table")
    ap.add_argument("--trace-base", type=lambda x: int(x, 0), default=None,
                    help=".TRACE section base address (default: auto-calibrate, fallback 0x08800000)")
    ap.add_argument("--trace-header-size", type=int, default=0,
                    help="skip N header bytes (TRACEADR-style files; default 16 when detected)")
    ap.add_argument("--ts-bytes", type=int, default=0,
                    help="host timestamp bytes appended per frame: 20 for DebugAnalyzer-saved .bin, 0 for third-party captures")
    ap.add_argument("--no-check-checksum", action="store_true", help="accept frames whose header XOR does not match")
    ap.add_argument("--no-auto-base", dest="auto_base", action="store_false", default=True,
                    help="disable .TRACE base auto-calibration")
    ap.add_argument("--out", help="write decoded text to this .log file (default: stdout)")
    ap.add_argument("--hexdump", action="store_true", help="print frame headers to stderr for calibration")
    ap.add_argument("--log-format", choices=("text", "official"), default="text",
                    help="text: [time] seq/it columns; official: DebugAnalyzer line layout for diff")
    ap.add_argument("--show-undecoded", action="store_true",
                    help="show FORMAT frames whose format string cannot be resolved "
                         "(structured placeholder incl. %s arguments, not raw hex)")
    ap.add_argument("--show-binary", action="store_true",
                    help="also show BT/HCI snoop and other binary frames (very noisy)")
    ap.add_argument("--infer-format", action="store_true",
                    help="HEURISTIC: guess a format string for index-mode FORMAT frames "
                         "when exactly one candidate matches argument counts; prefix line with ~")
    ap.add_argument("--dump-trace", action="store_true", help="list trace entries (offset, address, format)")
    ap.add_argument("--selftest", action="store_true", help="run synthetic-frame self test")
    args = ap.parse_args()

    db = TraceDB(args.trace, args.trace_base, args.trace_header_size)

    if args.dump_trace:
        print("trace: %s | size=%d | header=%s | base=0x%08X | entries=%d" %
              (args.trace, len(db.raw), db.has_header, db.base, len(db.entries)))
        for off, text in db.entries:
            print("  0x%04x  0x%08x  %s" % (off, db.base + off, text))
        if not args.raw and not args.selftest:
            return 0

    if args.selftest:
        return selftest(db)

    if not args.raw:
        ap.error("--raw is required unless --dump-trace or --selftest is used")

    data = sys.stdin.buffer.read() if args.raw == "-" else open(args.raw, "rb").read()
    lines, stats = decode_stream(args, db, data)
    text = "\n".join(lines) + ("\n" if lines else "")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote %d lines to %s" % (len(lines), args.out), file=sys.stderr)
    else:
        sys.stdout.write(text)
    print("stats: " + ", ".join("%s=%d" % kv for kv in sorted(stats.items())), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
