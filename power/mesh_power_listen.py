#!/usr/bin/env python3
"""Passive local reading of Xiaomi power strip (qmi.plug.psv3) electric
power from BLE Mesh advertisements. Listen-only: no transmission, no
adapter state change (HCI monitor channel).

Gemini audit gates applied (2027-01-01):
1. Monitor bind dev=0xFFFF ch=2, <HHH header, no 0x04 H4 byte in
   monitor payload, Num_Reports>1, LE extended adv 0x0D counted/logged.
2. External validation: SIG Mesh Profile sample Message #21 PDU in
   self-test; PECB privacy random = pdu[7:14]; IVI vs iv_index LSB
   (try iv-1 on IVI mismatch); CTL filter; AKF/AID; SEG counted/
   logged; virtual DST (0x8000-0xBFFF) skipped; math.isfinite power.
3. Counters every 30s; hex-dump decrypted Access PDUs from strip src.
   Vendor opcodes: C1 get, C2 status/reply, C3 set-ack, C4 set-unack,
   C5 changed indication.
4. Bounded dedup (OrderedDict cap), SO_RCVBUF 1MiB, fast-path NID
   filter before any AES.
"""
import argparse, collections, json, math, os, socket, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mesh_crypto import k2, k4, aes_ccm_encrypt, aes_ecb_encrypt

AF_BLUETOOTH = 31
BTPROTO_HCI = 1
HCI_CHANNEL_MONITOR = 2
HCI_DEV_NONE = 0xFFFF
OPCODE_NAMES = {0xC1: 'get', 0xC2: 'status', 0xC3: 'set_ack',
                0xC4: 'set_unack', 0xC5: 'changed'}

class Counters:
    KEYS = ('le_adv_02', 'le_adv_0d', 'ad_2a', 'nid_ok', 'net_ok',
            'src_0018', 'seg_0018', 'app_ok', 'dup', 'ctl', 'virt_dst')
    def __init__(self):
        self.c = collections.Counter()
    def inc(self, k, n=1):
        self.c[k] += n
    def snapshot(self):
        return {k: self.c.get(k, 0) for k in self.KEYS}

def aes_ccm_decrypt(key, nonce13, ciphertext, mic):
    plain, _ = aes_ccm_encrypt(key, nonce13, ciphertext)
    _, tag = aes_ccm_encrypt(key, nonce13, plain)
    return plain if tag == mic else None

class MeshDecryptor:
    """Precomputed keys; fast-path NID check before any AES."""
    def __init__(self, netkey, appkey, iv_index, counters=None):
        self.nid, self.enc_key, self.priv_key = k2(netkey)
        self.appkey = appkey
        self.aid = k4(appkey)
        self.iv = iv_index
        self.ctr = counters or Counters()

    def decrypt(self, pdu):
        """Return dict(src,dst,seq,access,seg) or None."""
        if len(pdu) < 14 or len(pdu) > 29:
            return None
        if (pdu[0] & 0x7f) != self.nid:      # fast path, no AES
            return None
        self.ctr.inc('nid_ok')
        ivi = pdu[0] >> 7
        # IVI is LSB of IV index; if mismatch, neighbour IV may apply
        ivs = [self.iv] if ivi == (self.iv & 1) else [max(self.iv - 1, 0), self.iv]
        for iv in ivs:
            out = self._decrypt_iv(pdu, iv)
            if out is not None:
                return out
        return None

    def _decrypt_iv(self, pdu, iv):
        # PECB = AES(PrivKey, 0^5 || IVIndex || PrivacyRandom)
        # PrivacyRandom = first 7 octets of EncDST||EncTransport||NetMIC
        # = pdu[7:14] (header is 7 bytes: IVI/NID + 6 obfuscated)
        pecb = aes_ecb_encrypt(self.priv_key,
                               bytes(5) + struct.pack('>I', iv) + pdu[7:14])
        header = bytes(pdu[1 + i] ^ pecb[i] for i in range(6))
        ctl, ttl = header[0] >> 7, header[0] & 0x7f
        if ctl:
            self.ctr.inc('ctl')
            return None  # control message (8-byte NetMIC), not access
        seq = int.from_bytes(header[1:4], 'big')
        src = int.from_bytes(header[4:6], 'big')
        if not (0x0001 <= src <= 0x7fff):
            return None  # SRC must be unicast
        net_nonce = (bytes([0, ttl]) + header[1:4] + header[4:6]
                     + bytes(2) + struct.pack('>I', iv))
        plain = aes_ccm_decrypt(self.enc_key, net_nonce, pdu[7:-4], pdu[-4:])
        if plain is None or len(plain) < 3:
            return None
        self.ctr.inc('net_ok')
        dst = int.from_bytes(plain[0:2], 'big')
        lower = plain[2:]
        seg = bool(lower[0] & 0x80)
        if src == 0x0018:
            self.ctr.inc('src_0018')
            if seg:
                self.ctr.inc('seg_0018')
        if seg:
            return {'src': src, 'dst': dst, 'seq': seq, 'access': None,
                    'seg': True, 'lower': lower.hex()}
        if 0x8000 <= dst <= 0xbfff:
            self.ctr.inc('virt_dst')
            return None  # virtual address: app nonce needs label UUID
        if not (lower[0] & 0x40):
            return None  # AKF=0: device-key, not appkey
        if (lower[0] & 0x3f) != self.aid:
            return None
        if len(lower) < 6:
            return None
        app_nonce = (bytes([1, 0]) + header[1:4] + header[4:6]
                     + plain[0:2] + struct.pack('>I', iv))
        access = aes_ccm_decrypt(self.appkey, app_nonce,
                                 lower[1:-4], lower[-4:])
        if access is None:
            return None
        self.ctr.inc('app_ok')
        return {'src': src, 'dst': dst, 'seq': seq, 'access': access,
                'seg': False, 'iv': iv}

def parse_miot_report(access):
    if len(access) < 5 or access[1] != 0x8f or access[2] != 0x03:
        return None
    return access[0], access[3], access[4], access[5:]

def decode_power(siid, piid, raw):
    if siid != 3 or len(raw) < 4:
        return None
    if piid == 2:
        v = struct.unpack('<f', raw[:4])[0]
        if math.isfinite(v) and 0 <= v <= 10000:
            return ('electric_power_w', v)
        return None
    if piid == 3:
        return ('voltage_mv', struct.unpack('<I', raw[:4])[0])
    if piid == 4:
        return ('current_ma', struct.unpack('<I', raw[:4])[0])
    if piid == 1:
        v = struct.unpack('<f', raw[:4])[0]
        return ('power_consumption', v) if math.isfinite(v) else None
    return None

def walk_ad(data, ctr):
    i = 0
    while i + 1 < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        if data[i + 1] == 0x2a:
            ctr.inc('ad_2a')
            yield data[i + 2:i + 1 + ln]
        i += 1 + ln

def iter_mesh_pdus(pkt, ctr):
    """Monitor-channel packet: <HHH header (opcode,index,len), payload
    is HCI event WITHOUT 0x04 H4 byte: [event_code][param_len][params].
    Also accepts raw H4 framing (0x04...) for self-test/offline use."""
    if len(pkt) >= 6:
        opcode, index, dlen = struct.unpack('<HHH', pkt[:6])
        if opcode in (2, 3, 4) and dlen == len(pkt) - 6:
            if opcode != 3 or index != 0:
                return  # only HCI Event packets from hci0
            pkt = pkt[6:]
    if pkt[:1] == b'\x04':
        pkt = pkt[1:]
    if len(pkt) < 2 or pkt[0] != 0x3e:
        return
    params = pkt[2:2 + pkt[1]]
    if not params:
        return
    sub = params[0]
    if sub == 0x0d:
        ctr.inc('le_adv_0d')
        # LE Extended Advertising Report: Num_Reports, then per report
        # event_type(2) addr_type(1) addr(6) pri_phy(1) sec_phy(1)
        # sid(1) tx_power(1) rssi(1) periodic_interval(2)
        # direct_addr_type(1) direct_addr(6) data_len(1) data; RSSI is
        # inside the fixed 24-byte header (offset+15), not trailing
        if len(params) < 2:
            return
        num, off = params[1], 2
        for _ in range(num):
            if off + 24 > len(params):
                return
            dlen = params[off + 23]
            data = params[off + 24:off + 24 + dlen]
            if len(data) < dlen:
                return
            yield from walk_ad(data, ctr)
            off += 24 + dlen
        return
    if sub != 0x02 or len(params) < 2:
        return
    ctr.inc('le_adv_02')
    num, off = params[1], 2
    for _ in range(num):
        if off + 9 > len(params):
            return
        dlen = params[off + 8]
        data = params[off + 9:off + 9 + dlen]
        if len(data) < dlen:
            return
        yield from walk_ad(data, ctr)
        off += 9 + dlen + 1  # + RSSI

def load_config(path):
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise SystemExit(f'config {path} must be 0600')
    cfg = json.load(open(path))
    netkey = bytes.fromhex(cfg['netkey'])
    appkey = bytes.fromhex(cfg['appkey'])
    assert len(netkey) == 16 and len(appkey) == 16
    return netkey, appkey, int(str(cfg.get('iv_index', 0)), 0), int(str(cfg.get('dst', 0x18)), 0)

def self_test():
    netkey = bytes.fromhex('7dd7364cd842ad18c17c2b820c84c3d6')
    appkey = bytes.fromhex('63964771734fbd76e3b40519d1d94a48')
    # --- External vector: SIG Mesh Profile v1.0.1 sample Message #21
    # (same vector asserted in audited Rust sender self-test).
    # IV=0x12345677 SEQ=0x07080a SRC=0x1234 DST=0xc105 TTL=3
    # Access = d50a0048656c6c6f ("Hello" vendor example)
    ctr = Counters()
    dec = MeshDecryptor(netkey, appkey, 0x12345677, ctr)
    assert dec.nid == 0x68 and dec.aid == 0x26
    pdu = bytes.fromhex('e84e8fbe003f58a4d61157bb76352ea6307eebfe0f30b83500e9')
    out = dec.decrypt(pdu)
    assert out and out['src'] == 0x1234 and out['dst'] == 0xc105 \
        and out['seq'] == 0x07080a and out['access'].hex() == 'd50a0048656c6c6f', out
    # tamper + wrong key reject
    bad = bytearray(pdu); bad[-5] ^= 1
    assert dec.decrypt(bytes(bad)) is None
    assert MeshDecryptor(bytes(16), appkey, 0x12345677).decrypt(pdu) is None
    # --- Roundtrip power report via spec keys (secondary check)
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    from mesh_crypto import build_network_pdu
    access = bytes([0xc2, 0x8f, 0x03, 3, 2]) + struct.pack('<f', 17.762)
    pdu2 = build_network_pdu(netkey, appkey, 0, 12345, 0x0018, 0x7e88, access, ttl=3)
    out2 = MeshDecryptor(netkey, appkey, 0, ctr).decrypt(pdu2)
    assert out2['access'] == access and out2['src'] == 0x18
    op, siid, piid, raw = parse_miot_report(access)
    assert OPCODE_NAMES[op] == 'status'
    name, val = decode_power(siid, piid, raw)
    assert name == 'electric_power_w' and abs(val - 17.762) < 1e-3
    assert decode_power(3, 2, struct.pack('<f', float('nan'))) is None
    assert decode_power(3, 2, struct.pack('<f', float('inf'))) is None
    # --- Monitor framing: <HHH header, no 0x04, Num_Reports=2
    ad = bytes([len(pdu2) + 1, 0x2a]) + pdu2
    rep = bytes([0x03, 0x00]) + bytes(6) + bytes([len(ad)]) + ad + b'\xc0'
    params = bytes([0x02, 2]) + rep + rep
    event = bytes([0x3e, len(params)]) + params
    mon = struct.pack('<HHH', 3, 0, len(event)) + event
    pdus = list(iter_mesh_pdus(mon, ctr))
    assert pdus == [pdu2, pdu2], pdus
    # extended adv 0x0D counted + parsed
    ext_rep = bytes(23) + bytes([len(ad)]) + ad
    params = bytes([0x0d, 1]) + ext_rep
    event = bytes([0x3e, len(params)]) + params
    mon = struct.pack('<HHH', 3, 0, len(event)) + event
    assert list(iter_mesh_pdus(mon, ctr)) == [pdu2]
    assert ctr.c['le_adv_0d'] == 1 and ctr.c['le_adv_02'] == 1
    print('self-test OK: SIG Message#21 external vector, tamper/wrong-key '
          'reject, monitor framing x2 reports, ext-adv, NaN/Inf reject, '
          'power decode; counters', ctr.snapshot())

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--config', default='/config/mesh_poc/config.json')
    ap.add_argument('--seconds', type=float, default=0)
    ap.add_argument('--out', default='')
    ap.add_argument('--self-test', action='store_true')
    a = ap.parse_args()
    if a.self_test:
        self_test(); return
    netkey, appkey, iv, strip_dst = load_config(a.config)
    ctr = Counters()
    dec = MeshDecryptor(netkey, appkey, iv, ctr)
    sock = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    sock.bind((HCI_DEV_NONE, HCI_CHANNEL_MONITOR))
    sock.settimeout(1.0)
    deadline = time.time() + a.seconds if a.seconds else None
    seen = collections.OrderedDict()  # dedup (src,iv,seq), inserted post-NetMIC-verify only
    last_stats = time.time()
    while deadline is None or time.time() < deadline:
        if time.time() - last_stats >= 30:
            last_stats = time.time()
            print(json.dumps({'ts': time.time(), 'stats': ctr.snapshot()}),
                  flush=True)
        try:
            pkt = sock.recv(8192)
        except socket.timeout:
            continue
        except OSError as e:
            print(json.dumps({'error': str(e)}), flush=True); break
        for pdu in iter_mesh_pdus(pkt, ctr):
            out = dec.decrypt(pdu)
            if out is None:
                continue
            key = (out['src'], out.get('iv', iv), out['seq'])
            if key in seen:
                ctr.inc('dup'); continue
            seen[key] = 1
            while len(seen) > 2048:
                seen.popitem(last=False)
            rec = {'ts': time.time(), 'src': hex(out['src']),
                   'dst': hex(out['dst']), 'seq': out['seq'],
                   'seg': out['seg']}
            if out['seg']:
                rec['lower'] = out.get('lower')
                if out['src'] == strip_dst:
                    print(json.dumps(rec), flush=True)
                continue
            if out['src'] == strip_dst:
                rec['access'] = out['access'].hex()  # hex-dump all opcodes
            rep = parse_miot_report(out['access'])
            if rep:
                op, siid, piid, raw = rep
                rec.update(opcode=hex(op),
                           opcode_name=OPCODE_NAMES.get(op, 'unknown'),
                           siid=siid, piid=piid)
                decv = decode_power(siid, piid, raw)
                if decv:
                    rec[decv[0]] = decv[1]
                    if decv[0] == 'electric_power_w' and a.out \
                            and out['src'] == strip_dst:
                        tmp = a.out + '.tmp'
                        with open(tmp, 'w') as f:
                            f.write(f'{decv[1]:.3f} {int(time.time())}\n')
                        os.replace(tmp, a.out)
            if out['src'] == strip_dst or rep:
                print(json.dumps(rec), flush=True)
    print(json.dumps({'ts': time.time(), 'stats_final': ctr.snapshot()}),
          flush=True)

if __name__ == '__main__':
    main()
