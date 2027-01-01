# Changelog

## 2027-01-01 — Local power reading (passive)

- Added `power/mesh_power_listen.py` (+ `power/mesh_crypto.py`): passive,
  listen-only local reading of the strip's electric power. Binds the HCI
  monitor channel (no transmission, no adapter state change), decrypts
  BLE Mesh network + application layers (k2/k4, PECB deobfuscation,
  AES-CCM MIC verification), and decodes the MiOT vendor report
  siid=3 / piid=2 (electric power, float watts). Latest value is
  atomically written to a file (`<watts> <unix_ts>`) for Home Assistant
  `command_line` consumption.
- Self-test includes the Bluetooth SIG Mesh Profile sample Message #21
  external vector, MIC-tamper and wrong-key rejection.
- Verified live 2027-01-01: strip published a `0xC5` changed indication
  of 28.77 W while the Mi cloud entity was stale at 17.762 W — local
  reading is the fresh source. Note the strip publishes sparsely
  (on change), so consumers should treat the timestamp as staleness
  information.
- Code reviewed by Cangheng (self-review + tests) and audited by
  Gemini (Neon, high thinking) before the supervised physical test.

## 2026-12-28 — Relicense

- License changed from MIT to MITNC-1.0 (MIT + NO CLAUDE).

## 2026-12-27 — Initial release

- Rust + Python Raw HCI MiOT vendor-payload control of
  `qmi.plug.psv3`, verified live on real hardware.
