# xiaomi-mesh

[中文说明](README.zh-CN.md)

Control a Xiaomi BLE Mesh power strip (`qmi.plug.psv3`) from a Linux
host's local Bluetooth adapter (e.g. a Raspberry Pi running Home
Assistant OS) via Raw HCI advertising — no ESP32, no GATT proxy, no
Xiaomi gateway, no closed-source binary.

The strip ignores SIG Generic OnOff; it responds to the Xiaomi MiOT
vendor payload. This tool builds a full Bluetooth Mesh network PDU
(s1/k2/k4, AES-CCM upper transport + network layer, PECB obfuscation,
per Bluetooth SIG Mesh Profile v1.0.1) and advertises it as AD
Type `0x2A` (`ADV_NONCONN_IND`, 100 ms interval, 350 ms burst)
through `AF_BLUETOOTH` / `HCI_CHANNEL_RAW`.

Two implementations with an identical CLI and compatible state files:

- **Rust** (`src/main.rs`) — production version. Zero external
  crates: AES-128/CMAC/CCM, minimal JSON, `flock`, and the HCI raw
  socket are implemented with `std` + direct libc FFI.
- **Python** (`mesh_poc.py`) — the original proof of concept and
  fallback. Requires Python 3 and `cryptography` (or explicit
  `--allow-software-aes`).

Verified live on real hardware on 2026-12-27 (OFF/ON, relay
actuation confirmed), then run on a schedule (off before peak tariff
hours, on after, with periodic reconciliation).

## Authors

<!-- ORDER: placeholder — final author order to be confirmed -->
1. Cangheng (苍衡) — implementation
2. Gemini — security audit
3. Junhao Wang (WN2NULL) — project initiator, hardware testing

## Build (Rust)

```sh
cargo build --release
# Raspberry Pi / HAOS (aarch64) static binary:
rustup target add aarch64-unknown-linux-musl
RUSTFLAGS="-C linker=rust-lld" cargo build --release --target aarch64-unknown-linux-musl
# -> target/aarch64-unknown-linux-musl/release/xiaomi-mesh
```

## Configuration

Copy `config.example.json` to `config.json`, fill in your own mesh
keys and addresses, and `chmod 600 config.json`. Keys come from your
own mesh provisioning (e.g. your existing mesh network's NetKey /
AppKey and the device's unicast address). **Never commit a real
`config.json`.**

```json
{
  "netkey": "00000000000000000000000000000000",
  "appkey": "11111111111111111111111111111111",
  "dst": "0x0018",
  "src": "0x7e88",
  "iv_index": 0
}
```

## Usage

```sh
# Self-test: SIG spec §8 vectors + safeguards (no Bluetooth, no keys)
./xiaomi-mesh --self-test
python3 mesh_poc.py --self-test

# Dry-run (default): build and print the PDU, transmit nothing
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --off --miot

# Transmit
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --off --miot --send
./xiaomi-mesh --config /path/to/config.json \
  --state-dir /path/to/state --on --miot --send
```

- `--miot` sends the Xiaomi vendor payload
  `[C4/C3][8F 03][siid=2][piid=1][value LE 4B][tid][type=1]`.
  Without it, SIG Generic OnOff (`0x8202`/`0x8203`) is sent, which
  this strip silently ignores.
- `--state-dir` must be an absolute path for `--send`; it holds the
  persisted SEQ/TID/rate state. Back it up, and never roll SEQ back
  after a frame may have been transmitted (replay protection).
- Scheduling is left to cron/systemd timers calling the binary.

## Safety

This switches real mains power. The safeguards are the point:

- Dry-run by default; `--send` requires an explicit absolute
  `--state-dir` and a `0600` config file.
- Exclusive non-blocking `flock`; corrupt/empty state **fails
  closed** instead of resetting.
- Persisted rate limits: ≥2 s between toggles, ≤6/min, ≤20/hour,
  ≤60/day; repeated violations auto-create a `KILL` switch file
  that blocks all sends until removed manually.
- SEQ/TID persisted atomically (tmp + fsync + rename + parent
  fsync, `0600`) **before** transmit; retries reuse the same PDU.
- HCI filter + Command Complete/Status verification, watchdog
  timeouts, ≤3 attempts with backoff.
- Advertising cleanup armed before enable; `Drop`/signal handlers
  always attempt to stop advertising.
- No keys in code, argv, or logs.

Known limitations: sharing `hci0` with `bluetoothd` via
`HCI_CHANNEL_RAW` is inherently racy (occasional
`Command Disallowed 0x0C`, possible disturbance of scanning);
a frame can occasionally be missed by the device, so schedule
periodic reconciliation sends. AES in the Rust version is not
constant-time. Test supervised, with a visible load, before
scheduling unattended.

## License

MITNC-1.0 (MIT + NO CLAUDE) — see [LICENSE](LICENSE).
