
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
