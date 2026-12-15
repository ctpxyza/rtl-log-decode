# rtl-log-decode

**Version 1.0.0** — Linux-side Realtek LOG UART capture + decode (no Windows DebugAnalyzer required for boot / DIRECT logs).

Pure Python 3.8+ standard library. No `pyserial`. Behaviour reconstruction for authorized interoperability research — **not** a copy of DebugAnalyzer and **not** vendor source recovery.

| Script | Role |
|---|---|
| `rtl_log_decode.py` | Offline: raw `.bin` → text `.log` |
| `rtl_log_live.py` | Live: serial / stdin / tcp / file → decode as bytes arrive |

## Requirements

- Python 3.8+
- USB–UART adapter that can do **2_000_000** baud (board LOG default)
- Matching `app.trace` from the **same firmware build** as the image on the board

## Install

```bash
git clone https://github.com/ctpxyza/rtl-log-decode.git
cd rtl-log-decode
# no pip install — run scripts directly
```

## Wiring (checklist)

1. Board **LOG TX** → adapter **RX**
2. Common GND
3. PC baud **2000000** (2M) — not 115200
4. Start capture **before** powering the board (boot log is a burst)

Verify the adapter really accepted 2M:

```bash
sudo stty -F /dev/ttyUSB0 2000000 raw -echo -ixon -ixoff -crtscts
stty -F /dev/ttyUSB0 speed   # must print 2000000
```

## Quick start

```bash
# Self-test (needs a real app.trace from your firmware build)
python3 rtl_log_decode.py --trace /path/to/app.trace --selftest
python3 rtl_log_live.py   --trace /path/to/app.trace --selftest

# Live capture + decode; keep raw for cross-check
python3 rtl_log_live.py --source serial --port /dev/ttyUSB0 --baud 2000000 \
    --trace /path/to/app.trace --out live.log --save-raw live_raw.bin

# Pipe from cat (same reliable read model as --serial-mode cat, the default)
cat /dev/ttyUSB0 | python3 rtl_log_live.py --source stdin \
    --trace /path/to/app.trace --out live.log

# Offline decode of a third-party raw capture (no PC timestamps)
python3 rtl_log_decode.py --raw live_raw.bin --trace /path/to/app.trace \
    --out decoded.log --show-undecoded

# Offline decode of a DebugAnalyzer-saved .bin (20-byte timestamps per frame)
python3 rtl_log_decode.py --raw official.bin --trace /path/to/app.trace \
    --ts-bytes 20 --log-format official --out decoded.log
```

Useful flags:

- `--save-raw` — keep pure bytes for later Windows / offline decode
- `--gap-warn 12` — silence warning (default 12 s; 0 = off)
- `--show-undecoded` — structured placeholders for unresolved FORMAT frames
- `--serial-mode cat` — **default**; do not switch to `vtime` unless A/B testing
- `--list-ports` — list serial devices (`rtl_log_live.py`)

## Capability boundary

| What | Status |
|---|---|
| Boot / ROM **DIRECT** plaintext frames | ✅ Decoded (validated against official `.log`) |
| App logs emitted via **DBG_DIRECT** (ASCII payload) | ✅ Visible on Linux |
| App `APP_PRINT_*` **index-mode FORMAT** frames | ❌ Needs vendor index tables; use Windows DebugAnalyzer or keep `--save-raw` |
| `--infer-format` | Heuristic only — **not** authoritative |

`app.trace` must match the flashed image. Rebuild firmware → regenerate and reload `app.trace`.

## Serial read model (why default is `cat`)

On some Linux USB-serial stacks, `select()`/`poll()` or short `VTIME` timeouts cancel the pending bulk-IN URB. The board keeps sending, the adapter FIFO overflows, and the host sees multi-second **zero-byte** gaps with no checksum errors.

Default `--serial-mode cat` mirrors `cat(1)`: `O_RDONLY` + `VMIN=1/VTIME=0` + a dedicated blocking reader thread. Prefer:

```bash
cat /dev/ttyUSB0 | python3 rtl_log_live.py --source stdin --trace app.trace
```

if you ever see unexplained long silences with `--source serial`.

## License

MIT — see [LICENSE](LICENSE).
