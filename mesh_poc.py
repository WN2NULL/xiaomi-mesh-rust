#!/usr/bin/env python3
"""BLE Mesh Generic OnOff POC via Linux Raw HCI (AD Type 0x2A).

Sends Generic OnOff Set (0x8202) / Set Unacknowledged (0x8203) to a
Xiaomi BLE Mesh power strip from a Raspberry Pi 5 (HAOS) local adapter.

Crypto implemented from Bluetooth SIG Mesh Profile v1.0.1:
  s1/k2 (NID, EncryptionKey, PrivacyKey), k4 (AID),
  AES-CCM upper transport (AppKey), AES-CCM network layer,
  PECB header obfuscation. Self-test uses spec section 8 sample data
  plus unit tests for HCI framing, event parsing and safeguards.

SAFETY / FAIL-SAFE DESIGN (see README.md):
  * dry-run is the DEFAULT; transmitting requires explicit --send,
    an explicit absolute --state-dir, a 0600 config file, and (unless
    --allow-software-aes) the audited `cryptography` AES backend
  * exclusive flock on the state dir; corrupt/empty state FAILS CLOSED
    (never silently reset SEQ/rate history)
  * rate limiting: >=2 s between toggles, <=6/min, <=20/hour, <=60/day,
    persisted across restarts; repeated violations auto-create KILL
  * bounded retries with backoff; default Unack, no blind repeat storm
  * SEQ and TID persisted atomically (unique tmp + fsync file + fsync
    parent dir + os.replace, mode 0600) BEFORE transmit
  * HCI_FILTER + Command Complete parsing: opcode must match and
    status must be 0, otherwise abort; watchdog timeouts on all ops
  * advertising cleanup armed BEFORE enable; finally + SIGINT/SIGTERM
    handlers always attempt disable; never left advertising-on
  * kill-switch file(s): cannot be disabled via config (empty string
    is an error; state-dir KILL is always checked)
Keys come from a JSON config file only; never hardcode real keys here.

IMPORTANT: sharing hci0 with bluetoothd via HCI_CHANNEL_RAW is
POC-ONLY. bluetoothd owns the adapter; raw commands can collide,
be overwritten, or disturb its scanning/advertising state. Production
must use a dedicated adapter (USB dongle / HCI_CHANNEL_USER) or the
BlueZ Mgmt Mesh API from a proper daemon (planned Rust version).
"""
import argparse, ctypes, fcntl, json, math, os, signal, socket, struct
import sys, tempfile, time

# ---------------------------------------------------------------- AES-128
# Pure-Python AES encrypt-only fallback (CMAC/CCM/ECB need encrypt only).
# If `cryptography` is installed it is used instead (faster, audited).
# --send REFUSES the pure-Python backend unless --allow-software-aes:
# it is unaudited and not constant-time.
_SBOX = []
def _init_sbox():
    p = q = 1
    sbox = [0]*256
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF
        if q & 0x80: q ^= 0x09
        x = q
        s = q
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF; s ^= x
        sbox[p] = (s ^ 0x63) & 0xFF
        if p == 1: break
    sbox[0] = 0x63
    return sbox
_SBOX = _init_sbox()
_RCON = [1,2,4,8,16,32,64,128,27,54]

def _aes_key_expand(key):
    w = list(key)
    for i in range(4, 44):
        t = w[4*(i-1):4*i]
        if i % 4 == 0:
            t = [_SBOX[t[1]] ^ _RCON[i//4-1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        w += [w[4*(i-4)+j] ^ t[j] for j in range(4)]
    return w

def _xtime(a): return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF

def _aes_encrypt_py(key, block):
    w = _aes_key_expand(key)
    s = [block[i] ^ w[i] for i in range(16)]  # column-major state
    for rnd in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[(i % 4) + 4*((i//4 + i % 4) % 4)] for i in range(16)]  # ShiftRows
        if rnd < 10:
            for c in range(4):
                a = s[4*c:4*c+4]
                s[4*c:4*c+4] = [
                    _xtime(a[0]) ^ _xtime(a[1]) ^ a[1] ^ a[2] ^ a[3],
                    a[0] ^ _xtime(a[1]) ^ _xtime(a[2]) ^ a[2] ^ a[3],
                    a[0] ^ a[1] ^ _xtime(a[2]) ^ _xtime(a[3]) ^ a[3],
                    _xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xtime(a[3])]
        s = [s[i] ^ w[16*rnd+i] for i in range(16)]
    return bytes(s)

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def aes_ecb_encrypt(key, block):
        e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return e.update(block) + e.finalize()
    AES_BACKEND = "cryptography"
    AES_IS_SOFTWARE_FALLBACK = False
except ImportError:
    aes_ecb_encrypt = _aes_encrypt_py
    AES_BACKEND = "pure-python fallback (install `cryptography` for speed/audit)"
    AES_IS_SOFTWARE_FALLBACK = True

def aes_cmac(key, msg):
    def dbl(b):
        n = int.from_bytes(b, 'big') << 1
        if b[0] & 0x80: n ^= 0x87
        return (n & (1 << 128) - 1).to_bytes(16, 'big')
    L = aes_ecb_encrypt(key, bytes(16))
    K1, K2 = dbl(L), dbl(dbl(L))
    blocks = [msg[i:i+16] for i in range(0, len(msg), 16)] or [b'']
    last = blocks[-1]
    if len(last) == 16:
        blocks[-1] = bytes(a ^ b for a, b in zip(last, K1))
    else:
        pad = last + b'\x80' + bytes(15 - len(last))
        blocks[-1] = bytes(a ^ b for a, b in zip(pad, K2))
    x = bytes(16)
    for blk in blocks:
        x = aes_ecb_encrypt(key, bytes(a ^ b for a, b in zip(x, blk)))
    return x

def aes_ccm_encrypt(key, nonce13, plaintext, mic_len=4):
    """AES-CCM, no AAD (Mesh upper/network layers use no AAD for unicast)."""
    L = 15 - len(nonce13)  # =2
    flags = ((mic_len - 2)//2 << 3) | (L - 1)
    b0 = bytes([flags]) + nonce13 + len(plaintext).to_bytes(L, 'big')
    x = aes_ecb_encrypt(key, b0)
    padded = plaintext + bytes((-len(plaintext)) % 16)
    for i in range(0, len(padded), 16):
        x = aes_ecb_encrypt(key, bytes(a ^ b for a, b in zip(x, padded[i:i+16])))
    tag = x[:mic_len]
    # CTR mode starting at counter 1; S0 masks the tag
    def ctr_block(n):
        return bytes([L - 1]) + nonce13 + n.to_bytes(L, 'big')
    s0 = aes_ecb_encrypt(key, ctr_block(0))
    tag = bytes(a ^ b for a, b in zip(tag, s0[:mic_len]))
    out = bytearray()
    for i in range(0, len(plaintext), 16):
        ks = aes_ecb_encrypt(key, ctr_block(1 + i//16))
        out += bytes(a ^ b for a, b in zip(plaintext[i:i+16], ks))
    return bytes(out), tag

# ---------------------------------------------------------------- Mesh crypto
def s1(m): return aes_cmac(bytes(16), m)

def k2(netkey, p=b'\x00'):
    t = aes_cmac(s1(b'smk2'), netkey)
    t1 = aes_cmac(t, p + b'\x01')
    t2 = aes_cmac(t, t1 + p + b'\x02')
    t3 = aes_cmac(t, t2 + p + b'\x03')
    return t1[-1] & 0x7F, t2, t3  # NID, EncryptionKey, PrivacyKey

def k4(appkey):
    t = aes_cmac(s1(b'smk4'), appkey)
    return aes_cmac(t, b'id6\x01')[-1] & 0x3F  # AID

def validate_ttl(ttl):
    # Mesh TTL: 0 or 2..127; TTL=1 is prohibited by the profile.
    if not isinstance(ttl, int) or isinstance(ttl, bool) \
            or ttl == 1 or not (0 <= ttl <= 127):
        raise ValueError(f"TTL {ttl!r} invalid (must be 0 or 2-127, never 1)")
    return ttl

def build_network_pdu(netkey, appkey, iv_index, seq, src, dst, access_payload, ttl=3):
    """Unsegmented access message -> Network PDU bytes."""
    validate_ttl(ttl)
    if not (1 <= len(access_payload) <= 11):
        raise ValueError(
            f"access payload {len(access_payload)}B outside 1-11B "
            "(empty invalid; >11B needs segmentation, not in POC)")
    nid, enc_key, priv_key = k2(netkey)
    aid = k4(appkey)
    # Upper transport: AES-CCM AppKey, application nonce (type 0x01, ASZMIC=0)
    app_nonce = (b'\x01\x00' + seq.to_bytes(3, 'big') + src.to_bytes(2, 'big')
                 + dst.to_bytes(2, 'big') + iv_index.to_bytes(4, 'big'))
    enc_access, trans_mic = aes_ccm_encrypt(appkey, app_nonce, access_payload, 4)
    lower = bytes([0x40 | aid]) + enc_access + trans_mic  # SEG=0 AKF=1
    # Network layer: AES-CCM EncryptionKey, network nonce (type 0x00, CTL=0)
    net_nonce = (bytes([0x00, ttl & 0x7F]) + seq.to_bytes(3, 'big')
                 + src.to_bytes(2, 'big') + b'\x00\x00' + iv_index.to_bytes(4, 'big'))
    enc_dst_transport, net_mic = aes_ccm_encrypt(
        enc_key, net_nonce, dst.to_bytes(2, 'big') + lower, 4)
    # Obfuscation: PECB = AES(PrivacyKey, 0^5 || IVIndex || PrivacyRandom[7])
    # PrivacyRandom = first 7 octets of (EncDST || EncTransportPDU || NetMIC).
    privacy_random = (enc_dst_transport + net_mic)[:7]
    pecb = aes_ecb_encrypt(priv_key, bytes(5) + iv_index.to_bytes(4, 'big') + privacy_random)
    header = bytes([ttl & 0x7F]) + seq.to_bytes(3, 'big') + src.to_bytes(2, 'big')
    obfuscated = bytes(a ^ b for a, b in zip(header, pecb[:6]))
    ivi_nid = bytes([((iv_index & 1) << 7) | nid])
    return ivi_nid + obfuscated + enc_dst_transport + net_mic

def generic_onoff_payload(on, tid, ack=False):
    if not (0 <= tid <= 0xFF):
        raise ValueError(f"TID {tid} outside 0-255")
    opcode = 0x8202 if ack else 0x8203
    return opcode.to_bytes(2, 'big') + bytes([1 if on else 0, tid & 0xFF])

def miot_switch_payload(on, tid, ack=False, siid=2, piid=1):
    """Xiaomi MiOT vendor model (Company 0x038F) Property Set.
    [C3/C4][8F 03][siid][piid][value LE 4B][tid][type=1 bool] = 11B."""
    if not (0 <= tid <= 0xFF):
        raise ValueError(f"TID {tid} outside 0-255")
    if not (1 <= siid <= 0xFF and 1 <= piid <= 0xFF):
        raise ValueError("siid/piid outside 1-255")
    op = 0xC3 if ack else 0xC4
    return (bytes([op, 0x8F, 0x03, siid, piid])
            + (1 if on else 0).to_bytes(4, 'little')
            + bytes([tid & 0xFF, 0x01]))

# ---------------------------------------------------------------- safeguards
class SafetyError(RuntimeError): pass

LIMITS = dict(min_toggle_interval_s=2.0, max_per_minute=6,
              max_per_hour=20, max_per_day=60,
              violation_kill_count=3, violation_window_s=3600,
              max_attempts=3, adv_burst_ms=350)

def atomic_write(path, data):
    """Unique tmp in same dir + fsync file + 0600 + os.replace +
    fsync parent dir. Crash at any point leaves old or new, never torn."""
    if isinstance(data, str):
        data = data.encode()
    parent = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=parent,
                               prefix='.' + os.path.basename(path) + '.',
                               suffix='.tmp')
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        tmp = None
        dfd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if tmp is not None:
            try: os.unlink(tmp)
            except OSError: pass

class StateLock:
    """Exclusive flock on <state-dir>/.lock for the whole send path.
    Non-blocking: a second concurrent instance fails closed instead of
    racing SEQ/rate state."""
    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, '.lock')
        self.fd = None
    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as e:
            os.close(self.fd); self.fd = None
            raise SafetyError(
                f"state lock held by another instance ({self.path}): {e}; "
                "refusing concurrent transmit")
        return self
    def __exit__(self, *exc):
        if self.fd is not None:
            try: fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally: os.close(self.fd); self.fd = None

def kill_switch_paths(cfg, state_dir):
    """State-dir KILL is ALWAYS checked. A config kill_switch_file adds
    a second path; empty/non-string is an error, never a disable."""
    paths = [os.path.join(state_dir, 'KILL')]
    if 'kill_switch_file' in cfg:
        extra = cfg['kill_switch_file']
        if not isinstance(extra, str) or not extra.strip():
            raise SafetyError(
                "config kill_switch_file is empty/invalid; the kill "
                "switch cannot be disabled via config")
        if extra not in paths:
            paths.append(extra)
    return paths

def check_kill_switch(cfg, state_dir):
    for path in kill_switch_paths(cfg, state_dir):
        if os.path.exists(path):
            raise SafetyError(
                f"kill-switch file present ({path}); refusing to transmit")

def validate_config(cfg):
    for name in ('netkey', 'appkey'):
        v = cfg.get(name, '')
        try: raw = bytes.fromhex(v)
        except (ValueError, TypeError): raise SafetyError(f"{name} is not valid hex")
        if len(raw) != 16: raise SafetyError(f"{name} must be 16 bytes (32 hex chars)")
    def _addr(name, default):
        v = cfg.get(name, default)
        if isinstance(v, bool):
            raise SafetyError(f"{name} {v!r} is a bool, not an address")
        try:
            return int(v, 0) if isinstance(v, str) else int(v)
        except (ValueError, TypeError):
            raise SafetyError(f"{name} {v!r} is not a valid address")
    dst = _addr('dst', 0)
    if not (0x0001 <= dst <= 0x7FFF):
        raise SafetyError(f"DST {dst:#x} not a unicast address (0x0001-0x7FFF)")
    src = _addr('src', 0x7E88)
    if not (0x0001 <= src <= 0x7FFF) or src == dst:
        raise SafetyError(f"SRC {src:#x} invalid or equals DST")
    iv_raw = cfg.get('iv_index', -1)
    if isinstance(iv_raw, bool):
        raise SafetyError(f"IV Index {iv_raw!r} is a bool, not an index")
    try:
        iv = int(iv_raw, 0) if isinstance(iv_raw, str) else int(iv_raw)
    except (ValueError, TypeError):
        raise SafetyError(f"IV Index {iv_raw!r} is not a valid integer")
    if not (0 <= iv <= 0xFFFFFFFF):
        raise SafetyError(f"IV Index {iv} implausible; aborting")
    return dst, src, iv

def _load_int_state(path, what, lo, hi):
    """Missing file -> None (fresh state). Existing but empty/corrupt/
    out-of-range -> SafetyError (fail closed, never silently reset)."""
    if not os.path.exists(path):
        return None
    try:
        raw = open(path, 'r').read()
    except OSError as e:
        raise SafetyError(f"cannot read {what} state {path}: {e}; aborting")
    text = raw.strip()
    if not text:
        raise SafetyError(f"{what} state {path} is empty/corrupt; "
                          "refusing to reset it (fail closed)")
    try:
        value = int(text, 10)
    except ValueError:
        raise SafetyError(f"{what} state {path} is corrupt ({text[:32]!r}); "
                          "refusing to reset it (fail closed)")
    if not (lo <= value <= hi):
        raise SafetyError(f"{what} state {value} outside {lo}-{hi}; aborting")
    return value

SEQ_LIMIT = 0x800000  # unified cap: SEQ must stay below this

class SeqStore:
    """SEQ strictly increases per SRC; persisted atomically BEFORE
    transmit, so a crash can only waste SEQ values (gaps are legal),
    never reuse one. No startup jump: atomic persist makes it needless,
    and blind jumps burn the 24-bit space / mask state loss."""
    def __init__(self, path):
        self.path = path
        value = _load_int_state(path, 'SEQ', 0, SEQ_LIMIT - 1)
        self.seq = value if value is not None else 0
        # _load_int_state already enforces seq < SEQ_LIMIT
    def next(self):
        self.seq += 1
        if self.seq >= SEQ_LIMIT:
            raise SafetyError("SEQ exhausted; IV Index update required, aborting")
        atomic_write(self.path, str(self.seq))
        return self.seq

class TidStore:
    """TID persisted monotonic (mod 256): each new command gets a fresh
    TID even across restarts, so receivers' dedup window cannot eat a
    legit toggle. Same-command retry uses --tid override instead."""
    def __init__(self, path):
        self.path = path
        value = _load_int_state(path, 'TID', 0, 0xFF)
        self.last = value  # None = never sent
    def preview_next(self):
        return 0 if self.last is None else (self.last + 1) & 0xFF
    def next(self):
        self.last = self.preview_next()
        atomic_write(self.path, str(self.last))
        return self.last

class RateLimiter:
    """Persisted across runs so cron/HA restarts cannot bypass limits.
    Corrupt/empty state fails closed. Repeated violations auto-create
    the KILL file (a buggy caller gets stopped, not just slowed)."""
    def __init__(self, path, kill_path=None):
        self.path = path
        self.kill_path = kill_path
        self.history, self.violations = [], []
        if os.path.exists(path):
            try:
                raw = open(path, 'r').read()
                if not raw.strip():
                    raise ValueError("empty file")
                data = json.loads(raw)
            except (OSError, ValueError) as e:
                raise SafetyError(
                    f"rate state {path} corrupt/empty ({e}); refusing to "
                    "reset it (fail closed)")
            if isinstance(data, list):        # legacy format: history only
                data = {'history': data, 'violations': []}
            if not isinstance(data, dict):
                raise SafetyError(f"rate state {path} corrupt (not an object); "
                                  "refusing to reset it (fail closed)")
            self.history = self._check_ts_list(data.get('history'), 'history')
            self.violations = self._check_ts_list(data.get('violations'), 'violations')
    @staticmethod
    def _check_ts_list(value, what):
        if not isinstance(value, list) or any(
                not isinstance(t, (int, float)) or isinstance(t, bool)
                or not math.isfinite(t) for t in value):
            raise SafetyError(f"rate state {what} corrupt; refusing to reset "
                              "it (fail closed)")
        return [float(t) for t in value]
    def _persist(self):
        atomic_write(self.path, json.dumps(
            {'history': self.history, 'violations': self.violations}))
    def _violation(self, now, msg):
        self.violations.append(now)
        self._persist()
        recent = [t for t in self.violations
                  if now - t < LIMITS['violation_window_s']]
        if len(recent) >= LIMITS['violation_kill_count'] and self.kill_path:
            atomic_write(self.kill_path,
                         f"auto kill-switch: {len(recent)} rate-limit "
                         f"violations within {LIMITS['violation_window_s']}s "
                         f"at {now}\n")
            raise SafetyError(
                f"{msg}; {len(recent)} violations in "
                f"{LIMITS['violation_window_s']}s -> auto kill-switch "
                f"created ({self.kill_path}); investigate caller, then "
                "remove KILL manually")
        raise SafetyError(msg)
    def check_and_record(self, now=None):
        now = time.time() if now is None else now
        if any(t > now + 60 for t in self.history + self.violations):
            raise SafetyError("rate state contains future timestamps; "
                              "clock/state corrupt, aborting (fail closed)")
        self.history = [t for t in self.history if now - t < 86400]
        self.violations = [t for t in self.violations
                           if now - t < LIMITS['violation_window_s']]
        if self.history and now - self.history[-1] < LIMITS['min_toggle_interval_s']:
            self._violation(now, "rate limit: toggles too frequent "
                            f"(<{LIMITS['min_toggle_interval_s']}s); relay protection")
        for window, cap, label in ((60, LIMITS['max_per_minute'], 'minute'),
                                   (3600, LIMITS['max_per_hour'], 'hour'),
                                   (86400, LIMITS['max_per_day'], 'day')):
            if sum(1 for t in self.history if now - t < window) >= cap:
                self._violation(now, f"rate limit: >{cap} commands/{label}")
        self.history.append(now)
        self._persist()

# ---------------------------------------------------------------- Raw HCI TX
AF_BLUETOOTH, BTPROTO_HCI, HCI_CHANNEL_RAW = 31, 1, 0
SOL_HCI, HCI_FILTER = 0, 2
HCI_COMMAND_PKT, HCI_EVENT_PKT = 0x01, 0x04
EVT_CMD_COMPLETE = 0x0E
EVT_CMD_STATUS = 0x0F
OGF_LE = 0x08
OCF_LE_SET_RANDOM_ADDR = 0x0005
OCF_LE_SET_ADV_PARAMS, OCF_LE_SET_ADV_DATA, OCF_LE_SET_ADV_ENABLE = 0x0006, 0x0008, 0x000A
ADV_INTERVAL = 0x00A0  # 0x00A0 * 0.625 ms = 100 ms (Mesh ADV bearer norm)

def _hci_cmd(ocf, params):
    opcode = (OGF_LE << 10) | ocf
    return bytes([HCI_COMMAND_PKT]) + struct.pack('<HB', opcode, len(params)) + params

def build_adv_params(own_addr_type=0x00):
    # LE Set Advertising Parameters: exactly 15 bytes
    # interval_min, interval_max, adv_type=ADV_NONCONN_IND(0x03),
    # own_addr_type, peer_addr_type, peer_addr[6], channel_map=0x07,
    # filter_policy=0x00
    return struct.pack('<HHBBB6sBB', ADV_INTERVAL, ADV_INTERVAL, 0x03,
                       own_addr_type, 0x00, b'\x00'*6, 0x07, 0x00)

def build_adv_data(ad_data):
    # LE Set Advertising Data: exactly 32 bytes (len + 31 padded)
    if not (1 <= len(ad_data) <= 31):
        raise SafetyError(f"AD data {len(ad_data)}B outside 1-31 bytes")
    return bytes([len(ad_data)]) + ad_data + bytes(31 - len(ad_data))

def build_adv_enable(on):
    return b'\x01' if on else b'\x00'  # exactly 1 byte

def parse_cmd_complete(data, expected_opcode):
    """Return status int if data is a Command Complete for
    expected_opcode, else None (other event / other opcode / runt)."""
    # HCI event packet: [0x04][event][plen][num_cmd_pkts][opcode LE][status]...
    if len(data) < 7 or data[0] != HCI_EVENT_PKT or data[1] != EVT_CMD_COMPLETE:
        return None
    if data[2] < 4 or len(data) < 3 + data[2]:
        return None
    opcode = struct.unpack_from('<H', data, 4)[0]
    if opcode != expected_opcode:
        return None
    return data[6]

def build_hci_filter():
    # struct hci_filter { u32 type_mask; u32 event_mask[2]; u16 opcode;
    # u16 padding } = 16 bytes with alignment padding.
    type_mask = 1 << HCI_EVENT_PKT
    event_mask0 = (1 << EVT_CMD_COMPLETE) | (1 << EVT_CMD_STATUS)
    return struct.pack('<IIIHH', type_mask, event_mask0, 0, 0, 0)

def parse_cmd_status(data, expected_opcode):
    """Return status if data is Command Status for expected_opcode."""
    # [0x04][0x0F][plen][status][num_cmd_pkts][opcode LE]
    if len(data) < 6 or data[0] != HCI_EVENT_PKT or data[1] != EVT_CMD_STATUS:
        return None
    if data[2] < 4 or len(data) < 3 + data[2]:
        return None
    if struct.unpack_from('<H', data, 5)[0] != expected_opcode:
        return None
    return data[3]

def _bind_hci(sock, dev_id, channel):
    """sock.bind() tuple form for HCI is not portable to Python < 3.14
    builds; fall back to libc bind() with a raw sockaddr_hci."""
    try:
        sock.bind((dev_id, channel))
        return
    except (TypeError, ValueError, AttributeError, OSError):
        pass  # tuple form unsupported here (Python < 3.14); use ctypes.
        # If the failure was real (no such device, no permission), the
        # libc bind below fails too and its errno is what we raise.
    class SockaddrHCI(ctypes.Structure):
        _fields_ = [('hci_family', ctypes.c_ushort),
                    ('hci_dev', ctypes.c_ushort),
                    ('hci_channel', ctypes.c_ushort)]
    addr = SockaddrHCI(AF_BLUETOOTH, dev_id, channel)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.bind(sock.fileno(), ctypes.byref(addr),
                 ctypes.sizeof(addr)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bind hci{dev_id} channel {channel}: "
                           f"{os.strerror(err)}")

class RawHCIAdvertiser:
    """Watchdog-timed HCI ops with verified Command Complete status;
    advertising cleanup armed BEFORE enable and always attempted on
    exit/exception/SIGINT/SIGTERM. POC-only on a shared adapter."""
    def __init__(self, dev_id=0, timeout_s=2.0):
        self.sock = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
        self.timeout_s = timeout_s
        self.sock.settimeout(timeout_s)  # watchdog: no op may hang
        try:
            _bind_hci(self.sock, dev_id, HCI_CHANNEL_RAW)
            self._set_filter()
        except Exception:
            self.sock.close()
            raise
        self._adv_on = False
        self._cleanup_armed = False
        self._old_handlers = {}
    def _set_filter(self):
        self.sock.setsockopt(SOL_HCI, HCI_FILTER, build_hci_filter())
    def _send_cmd(self, ocf, params, timeout_s=None):
        opcode = (OGF_LE << 10) | ocf
        self.sock.send(_hci_cmd(ocf, params))
        deadline = time.monotonic() + (self.timeout_s if timeout_s is None else timeout_s)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SafetyError(
                    f"HCI watchdog timeout waiting Command Complete "
                    f"opcode {opcode:#06x} (bluetoothd contention?)")
            self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(1024)
            except socket.timeout:
                raise SafetyError(
                    f"HCI watchdog timeout waiting Command Complete "
                    f"opcode {opcode:#06x} (bluetoothd contention?)")
            cs = parse_cmd_status(data, opcode)
            if cs is not None:
                if cs != 0:
                    raise SafetyError(
                        f"HCI command opcode {opcode:#06x} Command Status "
                        f"{cs:#04x}; aborting")
                continue  # accepted; Command Complete still expected
            status = parse_cmd_complete(data, opcode)
            if status is None:
                continue  # unrelated event; keep waiting until deadline
            if status != 0:
                raise SafetyError(
                    f"HCI command opcode {opcode:#06x} failed with "
                    f"status {status:#04x} (0x0C = Command Disallowed, "
                    "likely bluetoothd contention); aborting")
            return
    # -- signal safety: never die with advertising left on
    def _install_signal_handlers(self):
        def handler(signum, frame):
            self.stop()
            if signum == signal.SIGINT:
                raise KeyboardInterrupt
            raise SystemExit(128 + signum)
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self._old_handlers[sig] = signal.signal(sig, handler)
            except (ValueError, OSError):
                pass  # not main thread; finally-cleanup still applies
    def _restore_signal_handlers(self):
        for sig, old in self._old_handlers.items():
            try: signal.signal(sig, old)
            except (ValueError, OSError): pass
        self._old_handlers = {}
    def advertise(self, ad_data, burst_ms=LIMITS['adv_burst_ms'], nrpa=False):
        if len(ad_data) > 31: raise SafetyError("AD data >31 bytes")
        self._install_signal_handlers()
        try:
            own_addr_type = 0x00
            if nrpa:
                # Non-resolvable private address: top two bits of the
                # most-significant octet (last byte, LE order) = 0b00.
                # Opt-in: changing the shared adapter's random address
                # can disturb bluetoothd; enable on a dedicated adapter.
                addr = bytearray(os.urandom(6))
                addr[5] &= 0x3F
                if not any(addr):
                    addr[0] = 1
                self._send_cmd(OCF_LE_SET_RANDOM_ADDR, bytes(addr))
                own_addr_type = 0x01
            self._send_cmd(OCF_LE_SET_ADV_PARAMS, build_adv_params(own_addr_type))
            self._send_cmd(OCF_LE_SET_ADV_DATA, build_adv_data(ad_data))
            # Arm cleanup BEFORE enable: if enable succeeds but its
            # Command Complete is lost/races, finally still disables.
            self._cleanup_armed = True
            self._send_cmd(OCF_LE_SET_ADV_ENABLE, build_adv_enable(True))
            self._adv_on = True
            time.sleep(burst_ms / 1000.0)
        finally:
            try:
                self.stop()
            finally:
                self._restore_signal_handlers()
    def stop(self):
        """Unconditional disable attempt once cleanup is armed, even if
        we never confirmed enable. Best effort; never masks the
        original error, but always clears our flags."""
        if not self._cleanup_armed:
            return
        try:
            self._send_cmd(OCF_LE_SET_ADV_ENABLE, build_adv_enable(False),
                           timeout_s=0.5)
        except Exception as e:
            print(f"CRITICAL: failed to disable BLE advertising ({e}); "
                  "adapter may still be advertising - check manually",
                  file=sys.stderr)
        finally:
            self._adv_on = False
            self._cleanup_armed = False
            try: self.sock.settimeout(self.timeout_s)
            except Exception: pass
    def close(self):
        self.stop(); self.sock.close()
    def __enter__(self): return self
    def __exit__(self, *exc): self.close()

def transmit(ad_data, dev_id=0, nrpa=False):
    """Bounded attempts with backoff. Each attempt is one HCI burst;
    SEQ/TID are consumed once upstream, retries reuse the same PDU
    (receivers dedup by SEQ/TID), so a retry cannot double-toggle."""
    last = None
    for attempt in range(LIMITS['max_attempts']):
        try:
            with RawHCIAdvertiser(dev_id) as adv:
                adv.advertise(ad_data, nrpa=nrpa)
            return
        except (SafetyError, OSError) as e:
            last = e
            if attempt + 1 < LIMITS['max_attempts']:
                time.sleep(0.3 * (2 ** attempt))  # backoff 0.3/0.6 s
    raise SafetyError(
        f"HCI transmit failed after {LIMITS['max_attempts']} attempts: {last}")

# ---------------------------------------------------------------- self-test
def self_test():
    # SIG Mesh Profile v1.0.1 section 8.1/8.2 sample data
    netkey = bytes.fromhex('7dd7364cd842ad18c17c2b820c84c3d6')
    appkey = bytes.fromhex('63964771734fbd76e3b40519d1d94a48')
    nid, enc, priv = k2(netkey)
    assert nid == 0x68, hex(nid)
    assert enc.hex() == '0953fa93e7caac9638f58820220a398e'
    assert priv.hex() == '8b84eedec100067d670971dd2aa700cf'
    assert k4(appkey) == 0x26
    assert s1(b'test').hex() == 'b73cefbd641ef2ea598c2b6efb62f79c'
    # Full PDU: spec Message #21 (vendor access payload d50a0048656c6c6f,
    # SRC 1234 DST c105 SEQ 07080a IV 12345677 TTL 3)
    pdu = build_network_pdu(netkey, appkey, 0x12345677, 0x07080a,
                            0x1234, 0xc105, bytes.fromhex('d50a0048656c6c6f'), ttl=3)
    assert pdu.hex() == 'e84e8fbe003f58a4d61157bb76352ea6307eebfe0f30b83500e9', pdu.hex()
    # Payload / TTL validation
    for bad_payload in (b'', bytes(12)):
        try:
            build_network_pdu(netkey, appkey, 0, 1, 0x7E88, 0x0018, bad_payload)
            raise AssertionError("payload length not rejected")
        except ValueError:
            pass
    for bad_ttl in (1, -1, 128):
        try:
            validate_ttl(bad_ttl); raise AssertionError("TTL not rejected")
        except ValueError:
            pass
    assert validate_ttl(0) == 0 and validate_ttl(127) == 127
    # HCI command framing lengths (regression: adv params was 16B, spec 15B)
    assert len(build_adv_params()) == 15
    assert build_adv_params()[:4] == struct.pack('<HH', 0x00A0, 0x00A0)
    assert len(build_adv_data(bytes([2, 0x2A, 0x00]))) == 32
    assert len(build_adv_enable(True)) == 1
    for ocf, params, total in (
            (OCF_LE_SET_ADV_PARAMS, build_adv_params(), 4 + 15),
            (OCF_LE_SET_ADV_DATA, build_adv_data(b'\x02\x2a\x00'), 4 + 32),
            (OCF_LE_SET_ADV_ENABLE, build_adv_enable(True), 4 + 1),
            (OCF_LE_SET_RANDOM_ADDR, bytes(6), 4 + 6)):
        pkt = _hci_cmd(ocf, params)
        assert len(pkt) == total and pkt[0] == HCI_COMMAND_PKT
        assert pkt[3] == len(params)
        assert struct.unpack_from('<H', pkt, 1)[0] == (OGF_LE << 10) | ocf
    # Command Complete parsing: match+status, wrong opcode, runt, non-event
    opcode = (OGF_LE << 10) | OCF_LE_SET_ADV_ENABLE
    ok = bytes([0x04, 0x0E, 4, 1]) + struct.pack('<H', opcode) + b'\x00'
    err = bytes([0x04, 0x0E, 4, 1]) + struct.pack('<H', opcode) + b'\x0c'
    assert parse_cmd_complete(ok, opcode) == 0
    assert parse_cmd_complete(err, opcode) == 0x0C
    assert parse_cmd_complete(ok, opcode ^ 1) is None
    assert parse_cmd_complete(b'\x04\x0e\x04', opcode) is None
    assert parse_cmd_complete(b'\x01' + ok[1:], opcode) is None
    assert len(build_hci_filter()) == 16
    cs_ok = bytes([0x04, 0x0F, 4, 0x00, 1]) + struct.pack('<H', opcode)
    cs_err = bytes([0x04, 0x0F, 4, 0x0C, 1]) + struct.pack('<H', opcode)
    assert parse_cmd_status(cs_ok, opcode) == 0
    assert parse_cmd_status(cs_err, opcode) == 0x0C
    assert parse_cmd_status(cs_ok, opcode ^ 1) is None
    assert parse_cmd_status(ok, opcode) is None
    # validate_config: bool / garbage rejected as SafetyError
    good = {'netkey': '00'*16, 'appkey': '11'*16, 'dst': 0x18,
            'src': 0x7E88, 'iv_index': 0}
    assert validate_config(good) == (0x18, 0x7E88, 0)
    for bad in ({**good, 'dst': True}, {**good, 'iv_index': True},
                {**good, 'dst': 'zzz'}, {**good, 'iv_index': 'zzz'},
                {**good, 'src': None}):
        try:
            validate_config(bad); raise AssertionError(f"config {bad} not rejected")
        except SafetyError:
            pass
    # State safeguards in a temp dir (no Bluetooth, no real keys)
    with tempfile.TemporaryDirectory() as td:
        # atomic write: content + 0600
        p = os.path.join(td, 'seq.txt')
        atomic_write(p, '41')
        assert open(p).read() == '41'
        assert os.stat(p).st_mode & 0o077 == 0
        # SEQ: no startup jump, monotonic, corrupt/empty fail closed
        store = SeqStore(p)
        assert store.seq == 41 and store.next() == 42
        assert SeqStore(p).seq == 42
        for corrupt in ('', 'garbage', '-5', '999999999'):
            open(p, 'w').write(corrupt)
            try:
                SeqStore(p); raise AssertionError(f"SEQ {corrupt!r} not rejected")
            except SafetyError:
                pass
        # TID: monotonic mod 256, corrupt fail closed
        tp = os.path.join(td, 'tid.txt')
        tids = TidStore(tp)
        assert tids.preview_next() == 0 and tids.next() == 0
        assert TidStore(tp).next() == 1
        open(tp, 'w').write('')
        try:
            TidStore(tp); raise AssertionError("empty TID not rejected")
        except SafetyError:
            pass
        # Rate limiter: corrupt/empty fail closed
        rp = os.path.join(td, 'rate.json')
        for corrupt in ('', '{broken', '{"history":"x"}', '[1,"x"]'):
            open(rp, 'w').write(corrupt)
            try:
                RateLimiter(rp); raise AssertionError(f"rate {corrupt!r} not rejected")
            except SafetyError:
                pass
        # Rate caps: minute/hour/day + min interval (injected clock)
        os.unlink(rp)
        rl = RateLimiter(rp, kill_path=os.path.join(td, 'KILL'))
        t0 = 1_000_000.0
        for i in range(6):
            rl.check_and_record(now=t0 + i * 3)          # 6 within a minute
        try:
            rl.check_and_record(now=t0 + 18)
            raise AssertionError("per-minute cap not enforced")
        except SafetyError:
            pass
        rl2 = RateLimiter(rp)  # persisted history survives reload
        assert len(rl2.history) == 6
        # hourly cap: 20 spread over an hour, 21st rejected
        os.unlink(rp)
        rl = RateLimiter(rp)
        for i in range(20):
            rl.check_and_record(now=t0 + i * 170)
        try:
            rl.check_and_record(now=t0 + 20 * 170)
            raise AssertionError("per-hour cap not enforced")
        except SafetyError:
            pass
        # daily cap: 60 spread over a day, 61st rejected
        os.unlink(rp)
        rl = RateLimiter(rp)
        for i in range(60):
            rl.check_and_record(now=t0 + i * 1400)
        try:
            rl.check_and_record(now=t0 + 60 * 1400)
            raise AssertionError("per-day cap not enforced")
        except SafetyError:
            pass
        # auto-KILL after repeated violations
        os.unlink(rp)
        kill = os.path.join(td, 'KILL')
        rl = RateLimiter(rp, kill_path=kill)
        rl.check_and_record(now=t0)
        for i in range(3):
            try:
                rl.check_and_record(now=t0 + 0.5)  # min-interval violation
                raise AssertionError("min interval not enforced")
            except SafetyError:
                pass
        assert os.path.exists(kill), "auto kill-switch not created"
        # kill switch cannot be disabled by empty config value
        try:
            kill_switch_paths({'kill_switch_file': ''}, td)
            raise AssertionError("empty kill_switch_file not rejected")
        except SafetyError:
            pass
        assert os.path.join(td, 'KILL') in kill_switch_paths({}, td)
        # exclusive lock: second holder fails closed
        with StateLock(td):
            try:
                with StateLock(td):
                    raise AssertionError("second lock not rejected")
            except SafetyError:
                pass
    print(f"self-test OK (AES backend: {AES_BACKEND})")
    print("  k2/k4/s1 vectors + full Network PDU (spec msg #21) match")
    print("  HCI framing/event parsing + payload/TTL validation OK")
    print("  SEQ/TID/rate fail-closed, caps, auto-KILL, flock OK")

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--config', default='config.json')
    ap.add_argument('--state-dir', default=None,
                    help='state directory; for --send it is REQUIRED and '
                         'must be an absolute path')
    ap.add_argument('--on', action='store_true')
    ap.add_argument('--off', action='store_true')
    ap.add_argument('--ack', action='store_true', help='use 0x8202 (default Unack 0x8203)')
    ap.add_argument('--miot', action='store_true',
                    help='Xiaomi MiOT vendor payload C3/C4 8F03 siid2 piid1')
    ap.add_argument('--tid', type=int, default=None,
                    help='explicit TID 0-255 (retry of same command); '
                         'default: persisted monotonic TID')
    ap.add_argument('--ttl', type=int, default=3, help='Mesh TTL (0 or 2-127)')
    ap.add_argument('--nrpa', action='store_true',
                    help='use a non-resolvable private address '
                         '(dedicated adapter recommended)')
    ap.add_argument('--allow-software-aes', action='store_true',
                    help='allow --send with pure-Python AES fallback '
                         '(unaudited, not constant-time)')
    ap.add_argument('--send', action='store_true',
                    help='actually transmit (DEFAULT IS DRY-RUN)')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--dev', type=int, default=0, help='HCI device id (hci0=0)')
    args = ap.parse_args()
    if args.self_test:
        self_test(); return
    if args.on == args.off:
        ap.error('specify exactly one of --on/--off')
    try:
        validate_ttl(args.ttl)
    except ValueError as e:
        raise SafetyError(str(e))
    if args.tid is not None and not (0 <= args.tid <= 0xFF):
        raise SafetyError(f"--tid {args.tid} outside 0-255")
    state_dir = args.state_dir if args.state_dir is not None else '.'
    if args.send:
        if args.state_dir is None or not os.path.isabs(args.state_dir):
            raise SafetyError(
                "--send requires an explicit absolute --state-dir "
                "(refusing implicit/relative state location)")
        if not os.path.isdir(state_dir):
            raise SafetyError(f"--state-dir {state_dir} is not a directory")
        mode = os.stat(args.config).st_mode
        if mode & 0o077:
            raise SafetyError(
                f"config {args.config} mode {oct(mode & 0o777)} is "
                "group/world accessible; chmod 600 it before --send")
        if AES_IS_SOFTWARE_FALLBACK and not args.allow_software_aes:
            raise SafetyError(
                "refusing --send with pure-Python AES fallback "
                "(unaudited, not constant-time); install `cryptography` "
                "or pass --allow-software-aes explicitly")
    cfg = json.load(open(args.config))
    dst, src, iv = validate_config(cfg)
    netkey = bytes.fromhex(cfg['netkey'])
    appkey = bytes.fromhex(cfg['appkey'])
    if not args.send:
        # Dry-run: preview only. Consumes no SEQ/TID, takes no lock,
        # but corrupt state still fails closed and KILL is reported.
        seq_store = SeqStore(os.path.join(state_dir, 'seq.txt'))
        tid_store = TidStore(os.path.join(state_dir, 'tid.txt'))
        tid = args.tid if args.tid is not None else tid_store.preview_next()
        seq = seq_store.seq + 1
        payload = (miot_switch_payload(args.on, tid, ack=args.ack) if args.miot else generic_onoff_payload(args.on, tid, ack=args.ack))
        pdu = build_network_pdu(netkey, appkey, iv, seq, src, dst,
                                payload, ttl=args.ttl)
        ad = bytes([len(pdu) + 1, 0x2A]) + pdu
        print("DRY-RUN (no transmit; add --send to send)")
        for path in kill_switch_paths(cfg, state_dir):
            if os.path.exists(path):
                print(f"  WARNING: kill-switch present ({path}); "
                      "--send would be refused")
        print(f"  SRC={src:#06x} DST={dst:#06x} IV={iv} SEQ(preview)={seq} "
              f"TID={tid} TTL={args.ttl}")
        print(f"  access={payload.hex()}\n  network_pdu={pdu.hex()}\n"
              f"  ad_data={ad.hex()}")
        return
    # ---- transmit path: lock -> kill -> rate -> TID/SEQ persist -> TX
    with StateLock(state_dir):
        check_kill_switch(cfg, state_dir)
        # Read-only validation of ALL state first: constructors load and
        # fail closed on corrupt files without persisting anything, so a
        # corrupt seq/tid cannot leave rate/TID already recorded.
        rate = RateLimiter(os.path.join(state_dir, 'rate.json'),
                           kill_path=os.path.join(state_dir, 'KILL'))
        tid_store = TidStore(os.path.join(state_dir, 'tid.txt'))
        seq_store = SeqStore(os.path.join(state_dir, 'seq.txt'))
        rate.check_and_record()
        tid = args.tid if args.tid is not None else tid_store.next()
        seq = seq_store.next()
        payload = (miot_switch_payload(args.on, tid, ack=args.ack) if args.miot else generic_onoff_payload(args.on, tid, ack=args.ack))
        pdu = build_network_pdu(netkey, appkey, iv, seq, src, dst,
                                payload, ttl=args.ttl)
        ad = bytes([len(pdu) + 1, 0x2A]) + pdu
        transmit(ad, dev_id=args.dev, nrpa=args.nrpa)
    print(f"sent {'ON' if args.on else 'OFF'} SEQ={seq} TID={tid} "
          f"pdu={pdu.hex()}")
    print("confirm via passive status/power broadcast; do not blind-repeat")

if __name__ == '__main__':
    try:
        main()
    except SafetyError as e:
        print(f"SAFETY ABORT: {e}", file=sys.stderr); sys.exit(2)
