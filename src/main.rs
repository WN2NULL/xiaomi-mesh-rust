//! BLE Mesh control of a Xiaomi power strip via Linux Raw HCI (AD 0x2A).
//! Rust port of ../mesh_poc.py. Zero external crates: AES-128 (encrypt
//! only), AES-CMAC, AES-CCM, a minimal JSON parser, flock and the HCI
//! raw socket are implemented with std + direct libc FFI.
//!
//! SAFETY (identical to the Python version, which was audited):
//!  * dry-run is the DEFAULT; --send requires an explicit absolute
//!    --state-dir and a 0600 config file
//!  * exclusive non-blocking flock on <state-dir>/.lock
//!  * corrupt/empty state FAILS CLOSED (never silently reset)
//!  * rate limits persisted: >=2s between toggles, <=6/min, <=20/hour,
//!    <=60/day; repeated violations auto-create the KILL file
//!  * SEQ/TID persisted atomically (unique tmp + fsync + rename +
//!    parent fsync, 0600) BEFORE transmit
//!  * HCI_FILTER + Command Complete/Status parsing, watchdog timeouts
//!  * advertising cleanup armed BEFORE enable; Drop + SIGINT/SIGTERM
//!    handler always attempt disable
//!  * kill switch cannot be disabled via config
//!
//! NOTE: the AES implementation here is our own (like Python's pure
//! fallback) but verified byte-for-byte against SIG Mesh Profile
//! section 8 vectors in --self-test. It is not constant-time; keys are
//! short-lived per-command and the threat model is a home LAN device.
//! Sharing hci0 with bluetoothd via HCI_CHANNEL_RAW remains POC-grade:
//! commands can collide with bluetoothd (status 0x0C), retries reuse
//! the same PDU so a retry cannot double-toggle.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ------------------------------------------------------------------ error
#[derive(Debug)]
struct SafetyError(String);
impl std::fmt::Display for SafetyError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}", self.0) }
}
type SResult<T> = Result<T, SafetyError>;
fn se<T>(msg: impl Into<String>) -> SResult<T> { Err(SafetyError(msg.into())) }

// ------------------------------------------------------------------ AES-128
const SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];
const RCON: [u8; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54];

fn xtime(a: u8) -> u8 { (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 } }

fn aes_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    // Key expansion (176 bytes), column-major state: same layout as Python.
    let mut w = [0u8; 176];
    w[..16].copy_from_slice(key);
    for i in 4..44 {
        let mut t = [w[4 * (i - 1)], w[4 * (i - 1) + 1], w[4 * (i - 1) + 2], w[4 * (i - 1) + 3]];
        if i % 4 == 0 {
            t = [SBOX[t[1] as usize] ^ RCON[i / 4 - 1], SBOX[t[2] as usize],
                 SBOX[t[3] as usize], SBOX[t[0] as usize]];
        }
        for j in 0..4 { w[4 * i + j] = w[4 * (i - 4) + j] ^ t[j]; }
    }
    let mut s = [0u8; 16];
    for i in 0..16 { s[i] = block[i] ^ w[i]; }
    for rnd in 1..=10usize {
        for b in s.iter_mut() { *b = SBOX[*b as usize]; }
        let old = s;
        for i in 0..16 { s[i] = old[(i % 4) + 4 * ((i / 4 + i % 4) % 4)]; } // ShiftRows
        if rnd < 10 {
            for c in 0..4 {
                let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
                s[4 * c]     = xtime(a[0]) ^ xtime(a[1]) ^ a[1] ^ a[2] ^ a[3];
                s[4 * c + 1] = a[0] ^ xtime(a[1]) ^ xtime(a[2]) ^ a[2] ^ a[3];
                s[4 * c + 2] = a[0] ^ a[1] ^ xtime(a[2]) ^ xtime(a[3]) ^ a[3];
                s[4 * c + 3] = xtime(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ xtime(a[3]);
            }
        }
        for i in 0..16 { s[i] ^= w[16 * rnd + i]; }
    }
    s
}

fn xor16(a: &[u8; 16], b: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 { out[i] = a[i] ^ b.get(i).copied().unwrap_or(0); }
    out
}

fn aes_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    fn dbl(b: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        let mut carry = 0u8;
        for i in (0..16).rev() {
            out[i] = (b[i] << 1) | carry;
            carry = b[i] >> 7;
        }
        if b[0] & 0x80 != 0 { out[15] ^= 0x87; }
        out
    }
    let l = aes_encrypt(key, &[0u8; 16]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);
    let nblocks = if msg.is_empty() { 1 } else { (msg.len() + 15) / 16 };
    let mut x = [0u8; 16];
    for i in 0..nblocks {
        let start = i * 16;
        let chunk = &msg[start.min(msg.len())..(start + 16).min(msg.len())];
        let blk: [u8; 16] = if i == nblocks - 1 {
            if chunk.len() == 16 {
                xor16(&k1, chunk)
            } else {
                let mut pad = [0u8; 16];
                pad[..chunk.len()].copy_from_slice(chunk);
                pad[chunk.len()] = 0x80;
                xor16(&k2, &pad)
            }
        } else {
            let mut b = [0u8; 16];
            b.copy_from_slice(chunk);
            b
        };
        x = aes_encrypt(key, &xor16(&x, &blk));
    }
    x
}

/// AES-CCM, no AAD, 13-byte nonce, 4-byte MIC (Mesh upper/network layers).
fn aes_ccm_encrypt(key: &[u8; 16], nonce13: &[u8; 13], plaintext: &[u8]) -> (Vec<u8>, [u8; 4]) {
    let mic_len = 4usize;
    let l = 2usize; // 15 - 13
    let flags = (((mic_len - 2) / 2) << 3 | (l - 1)) as u8;
    let mut b0 = [0u8; 16];
    b0[0] = flags;
    b0[1..14].copy_from_slice(nonce13);
    b0[14..16].copy_from_slice(&(plaintext.len() as u16).to_be_bytes());
    let mut x = aes_encrypt(key, &b0);
    let mut off = 0;
    while off < plaintext.len() {
        let end = (off + 16).min(plaintext.len());
        x = aes_encrypt(key, &xor16(&x, &plaintext[off..end]));
        off = end;
    }
    let ctr = |n: u16| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0] = (l - 1) as u8;
        b[1..14].copy_from_slice(nonce13);
        b[14..16].copy_from_slice(&n.to_be_bytes());
        aes_encrypt(key, &b)
    };
    let s0 = ctr(0);
    let mut tag = [0u8; 4];
    for i in 0..4 { tag[i] = x[i] ^ s0[i]; }
    let mut out = Vec::with_capacity(plaintext.len());
    let mut i = 0;
    while i < plaintext.len() {
        let ks = ctr(1 + (i / 16) as u16);
        let end = (i + 16).min(plaintext.len());
        for j in i..end { out.push(plaintext[j] ^ ks[j - i]); }
        i = end;
    }
    (out, tag)
}

// ------------------------------------------------------------------ Mesh crypto
fn s1(m: &[u8]) -> [u8; 16] { aes_cmac(&[0u8; 16], m) }

fn k2(netkey: &[u8; 16]) -> (u8, [u8; 16], [u8; 16]) {
    let t = aes_cmac(&s1(b"smk2"), netkey);
    let t1 = aes_cmac(&t, &[0x00, 0x01]);
    let mut m2 = Vec::from(&t1[..]); m2.extend_from_slice(&[0x00, 0x02]);
    let t2 = aes_cmac(&t, &m2);
    let mut m3 = Vec::from(&t2[..]); m3.extend_from_slice(&[0x00, 0x03]);
    let t3 = aes_cmac(&t, &m3);
    (t1[15] & 0x7f, t2, t3) // NID, EncryptionKey, PrivacyKey
}

fn k4(appkey: &[u8; 16]) -> u8 {
    let t = aes_cmac(&s1(b"smk4"), appkey);
    aes_cmac(&t, b"id6\x01")[15] & 0x3f // AID
}

fn validate_ttl(ttl: i64) -> SResult<u8> {
    if ttl == 1 || !(0..=127).contains(&ttl) {
        return se(format!("TTL {ttl} invalid (must be 0 or 2-127, never 1)"));
    }
    Ok(ttl as u8)
}

fn build_network_pdu(netkey: &[u8; 16], appkey: &[u8; 16], iv: u32, seq: u32,
                     src: u16, dst: u16, access: &[u8], ttl: u8) -> SResult<Vec<u8>> {
    if access.is_empty() || access.len() > 11 {
        return se(format!("access payload {}B outside 1-11B (empty invalid; >11B needs segmentation)", access.len()));
    }
    let (nid, enc_key, priv_key) = k2(netkey);
    let aid = k4(appkey);
    let mut app_nonce = [0u8; 13];
    app_nonce[0] = 0x01;
    app_nonce[2..5].copy_from_slice(&seq.to_be_bytes()[1..]);
    app_nonce[5..7].copy_from_slice(&src.to_be_bytes());
    app_nonce[7..9].copy_from_slice(&dst.to_be_bytes());
    app_nonce[9..13].copy_from_slice(&iv.to_be_bytes());
    let (enc_access, trans_mic) = aes_ccm_encrypt(appkey, &app_nonce, access);
    let mut lower = vec![0x40 | aid];
    lower.extend_from_slice(&enc_access);
    lower.extend_from_slice(&trans_mic);
    let mut net_nonce = [0u8; 13];
    net_nonce[1] = ttl & 0x7f;
    net_nonce[2..5].copy_from_slice(&seq.to_be_bytes()[1..]);
    net_nonce[5..7].copy_from_slice(&src.to_be_bytes());
    net_nonce[9..13].copy_from_slice(&iv.to_be_bytes());
    let mut net_plain = Vec::from(&dst.to_be_bytes()[..]);
    net_plain.extend_from_slice(&lower);
    let (enc_dst_transport, net_mic) = aes_ccm_encrypt(&enc_key, &net_nonce, &net_plain);
    let mut pecb_in = [0u8; 16];
    pecb_in[5..9].copy_from_slice(&iv.to_be_bytes());
    let mut pr = Vec::from(&enc_dst_transport[..]);
    pr.extend_from_slice(&net_mic);
    pecb_in[9..16].copy_from_slice(&pr[..7]);
    let pecb = aes_encrypt(&priv_key, &pecb_in);
    let mut header = [0u8; 6];
    header[0] = ttl & 0x7f;
    header[1..4].copy_from_slice(&seq.to_be_bytes()[1..]);
    header[4..6].copy_from_slice(&src.to_be_bytes());
    let mut pdu = vec![((iv & 1) as u8) << 7 | nid];
    for i in 0..6 { pdu.push(header[i] ^ pecb[i]); }
    pdu.extend_from_slice(&enc_dst_transport);
    pdu.extend_from_slice(&net_mic);
    Ok(pdu)
}

fn generic_onoff_payload(on: bool, tid: u8, ack: bool) -> Vec<u8> {
    let opcode: u16 = if ack { 0x8202 } else { 0x8203 };
    let mut v = Vec::from(&opcode.to_be_bytes()[..]);
    v.push(if on { 1 } else { 0 });
    v.push(tid);
    v
}

/// Xiaomi MiOT vendor model (Company 0x038F) Property Set:
/// [C3 ack / C4 unack][8F 03][siid][piid][value LE 4B][tid][type=1] = 11B.
fn miot_switch_payload(on: bool, tid: u8, ack: bool, siid: u8, piid: u8) -> SResult<Vec<u8>> {
    if siid == 0 || piid == 0 { return se("siid/piid outside 1-255"); }
    let mut v = vec![if ack { 0xc3 } else { 0xc4 }, 0x8f, 0x03, siid, piid];
    v.extend_from_slice(&(if on { 1u32 } else { 0 }).to_le_bytes());
    v.push(tid);
    v.push(0x01);
    Ok(v)
}

fn hex_encode(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 { return None; }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

// ------------------------------------------------------------------ minimal JSON
#[derive(Debug, Clone)]
enum Json { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<Json>), Obj(Vec<(String, Json)>) }
impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(m) = self { m.iter().find(|(k, _)| k == key).map(|(_, v)| v) } else { None }
    }
}
struct JsonParser<'a> { b: &'a [u8], i: usize }
impl<'a> JsonParser<'a> {
    fn ws(&mut self) { while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() { self.i += 1; } }
    fn parse(&mut self) -> SResult<Json> {
        self.ws();
        let v = self.value()?;
        self.ws();
        if self.i != self.b.len() { return se("trailing data after JSON value"); }
        Ok(v)
    }
    fn value(&mut self) -> SResult<Json> {
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut obj = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') { self.i += 1; return Ok(Json::Obj(obj)); }
                loop {
                    self.ws();
                    let key = match self.value()? { Json::Str(s) => s, _ => return se("object key not string") };
                    self.ws();
                    if self.b.get(self.i) != Some(&b':') { return se("expected ':' in object"); }
                    self.i += 1;
                    if obj.iter().any(|(k, _)| *k == key) {
                        return se(format!("duplicate JSON object key {key:?}"));
                    }
                    let val = self.value()?;
                    obj.push((key, val));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => { self.i += 1; }
                        Some(b'}') => { self.i += 1; break; }
                        _ => return se("expected ',' or '}' in object"),
                    }
                }
                Ok(Json::Obj(obj))
            }
            Some(b'[') => {
                self.i += 1;
                let mut arr = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') { self.i += 1; return Ok(Json::Arr(arr)); }
                loop {
                    arr.push(self.value()?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => { self.i += 1; }
                        Some(b']') => { self.i += 1; break; }
                        _ => return se("expected ',' or ']' in array"),
                    }
                }
                Ok(Json::Arr(arr))
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => { self.lit("true")?; Ok(Json::Bool(true)) }
            Some(b'f') => { self.lit("false")?; Ok(Json::Bool(false)) }
            Some(b'n') => { self.lit("null")?; Ok(Json::Null) }
            Some(c) if *c == b'-' || c.is_ascii_digit() => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') { self.i += 1; }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap_or("");
                s.parse::<f64>().map(Json::Num).map_err(|_| SafetyError(format!("bad number {s:?}")))
            }
            _ => se("unexpected character in JSON"),
        }
    }
    fn lit(&mut self, s: &str) -> SResult<()> {
        if self.b[self.i..].starts_with(s.as_bytes()) { self.i += s.len(); Ok(()) }
        else { se(format!("bad JSON literal, expected {s}")) }
    }
    fn string(&mut self) -> SResult<String> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            match self.b.get(self.i) {
                None => return se("unterminated JSON string"),
                Some(b'"') => { self.i += 1; return Ok(out); }
                Some(b'\\') => {
                    self.i += 1;
                    match self.b.get(self.i) {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'/') => out.push('/'),
                        Some(b'n') => out.push('\n'),
                        Some(b't') => out.push('\t'),
                        Some(b'r') => out.push('\r'),
                        Some(b'b') => out.push('\u{08}'),
                        Some(b'f') => out.push('\u{0c}'),
                        Some(b'u') => {
                            let hex = self.b.get(self.i + 1..self.i + 5)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .ok_or_else(|| SafetyError("bad JSON \\u escape".into()))?;
                            if hex.len() != 4 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                                return se("bad JSON \\u escape");
                            }
                            let cp = u32::from_str_radix(hex, 16)
                                .map_err(|_| SafetyError("bad JSON \\u escape".into()))?;
                            // reject surrogates (no pair handling) and invalid
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| SafetyError("bad JSON \\u codepoint".into()))?;
                            out.push(ch);
                            self.i += 4;
                        }
                        _ => return se("bad JSON escape"),
                    }
                    self.i += 1;
                }
                Some(_) => {
                    // copy one UTF-8 char
                    let rest = &self.b[self.i..];
                    let s = std::str::from_utf8(rest).map_err(|_| SafetyError("invalid UTF-8 in JSON".into()))?;
                    let ch = s.chars().next().unwrap();
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }
}
fn parse_json(text: &str) -> SResult<Json> { JsonParser { b: text.as_bytes(), i: 0 }.parse() }

// ------------------------------------------------------------------ safeguards
const MIN_TOGGLE_INTERVAL_S: f64 = 2.0;
const MAX_PER_MINUTE: usize = 6;
const MAX_PER_HOUR: usize = 20;
const MAX_PER_DAY: usize = 60;
const VIOLATION_KILL_COUNT: usize = 3;
const VIOLATION_WINDOW_S: f64 = 3600.0;
const MAX_ATTEMPTS: usize = 3;
const ADV_BURST_MS: u64 = 350;
const SEQ_LIMIT: u32 = 0x80_0000;

fn atomic_write(path: &Path, data: &[u8]) -> SResult<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new(".")).to_path_buf();
    let base = path.file_name().unwrap_or_default().to_string_lossy();
    let mut tmp_path = PathBuf::new();
    let mut file = None;
    for n in 0..100u32 {
        let cand = parent.join(format!(".{base}.{}.{n}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&cand) {
            Ok(f) => { tmp_path = cand; file = Some(f); break; }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return se(format!("atomic_write create {}: {e}", cand.display())),
        }
    }
    let mut file = match file { Some(f) => f, None => return se("atomic_write: cannot create tmp file") };
    let result = (|| -> SResult<()> {
        file.write_all(data).map_err(|e| SafetyError(e.to_string()))?;
        file.sync_all().map_err(|e| SafetyError(e.to_string()))?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|e| SafetyError(e.to_string()))?;
        let dir = fs::File::open(&parent).map_err(|e| SafetyError(e.to_string()))?;
        dir.sync_all().map_err(|e| SafetyError(e.to_string()))?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&tmp_path); }
    result
}

// libc FFI (no crates)
extern "C" {
    fn open(path: *const std::os::raw::c_char, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const u8, len: u32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const u8, len: u32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn signal(signum: i32, handler: usize) -> usize;
    fn __errno_location() -> *mut i32;
    fn _exit(code: i32) -> !;
}
fn errno() -> i32 { unsafe { *__errno_location() } }
fn os_err(what: &str) -> SafetyError {
    SafetyError(format!("{what}: {}", std::io::Error::from_raw_os_error(errno())))
}

struct StateLock { fd: i32 }
impl StateLock {
    fn acquire(state_dir: &Path) -> SResult<StateLock> {
        let path = state_dir.join(".lock");
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        const O_RDWR: i32 = 0o2;
        const O_CREAT: i32 = 0o100;
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(target_arch = "x86_64")]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(any(target_arch = "aarch64", target_arch = "arm", target_arch = "x86_64")))]
        compile_error!("unsupported arch: O_NOFOLLOW value unknown");
        let fd = unsafe { open(c.as_ptr(), O_RDWR | O_CREAT | O_NOFOLLOW, 0o600) };
        if fd < 0 { return Err(os_err(&format!("open lock {}", path.display()))); }
        const LOCK_EX: i32 = 2;
        const LOCK_NB: i32 = 4;
        if unsafe { flock(fd, LOCK_EX | LOCK_NB) } != 0 {
            let e = os_err(&format!("state lock held by another instance ({}); refusing concurrent transmit", path.display()));
            unsafe { close(fd) };
            return Err(e);
        }
        Ok(StateLock { fd })
    }
}
impl Drop for StateLock {
    fn drop(&mut self) { unsafe { flock(self.fd, 8); close(self.fd); } } // LOCK_UN=8
}

fn kill_switch_paths(cfg: &Json, state_dir: &Path) -> SResult<Vec<PathBuf>> {
    let mut paths = vec![state_dir.join("KILL")];
    if let Some(extra) = cfg.get("kill_switch_file") {
        match extra {
            Json::Str(s) if !s.trim().is_empty() => {
                let p = PathBuf::from(s);
                if !paths.contains(&p) { paths.push(p); }
            }
            _ => return se("config kill_switch_file is empty/invalid; the kill switch cannot be disabled via config"),
        }
    }
    Ok(paths)
}
fn check_kill_switch(cfg: &Json, state_dir: &Path) -> SResult<()> {
    for p in kill_switch_paths(cfg, state_dir)? {
        if p.exists() { return se(format!("kill-switch file present ({}); refusing to transmit", p.display())); }
    }
    Ok(())
}

fn json_int(v: Option<&Json>, name: &str, default: Option<i64>) -> SResult<i64> {
    match v {
        None => default.ok_or_else(|| SafetyError(format!("{name} missing"))),
        Some(Json::Bool(b)) => se(format!("{name} {b} is a bool, not an address")),
        Some(Json::Num(n)) if n.fract() == 0.0 && n.is_finite() => Ok(*n as i64),
        Some(Json::Str(s)) => {
            let s = s.trim();
            let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                i64::from_str_radix(h, 16)
            } else { s.parse::<i64>() };
            parsed.map_err(|_| SafetyError(format!("{name} {s:?} is not a valid address")))
        }
        Some(_) => se(format!("{name} is not a valid address")),
    }
}

struct Config { netkey: [u8; 16], appkey: [u8; 16], dst: u16, src: u16, iv: u32 }
fn validate_config(cfg: &Json) -> SResult<Config> {
    let key = |name: &str| -> SResult<[u8; 16]> {
        let v = match cfg.get(name) { Some(Json::Str(s)) => s.clone(), _ => String::new() };
        let raw = hex_decode(&v).ok_or_else(|| SafetyError(format!("{name} is not valid hex")))?;
        if raw.len() != 16 { return se(format!("{name} must be 16 bytes (32 hex chars)")); }
        let mut k = [0u8; 16]; k.copy_from_slice(&raw); Ok(k)
    };
    let netkey = key("netkey")?;
    let appkey = key("appkey")?;
    let dst = json_int(cfg.get("dst"), "dst", Some(0))?;
    if !(0x0001..=0x7fff).contains(&dst) {
        return se(format!("DST {dst:#x} not a unicast address (0x0001-0x7FFF)"));
    }
    let src = json_int(cfg.get("src"), "src", Some(0x7e88))?;
    if !(0x0001..=0x7fff).contains(&src) || src == dst {
        return se(format!("SRC {src:#x} invalid or equals DST"));
    }
    let iv = json_int(cfg.get("iv_index"), "iv_index", Some(-1))?;
    if !(0..=0xffff_ffff).contains(&iv) { return se(format!("IV Index {iv} implausible; aborting")); }
    Ok(Config { netkey, appkey, dst: dst as u16, src: src as u16, iv: iv as u32 })
}

fn load_int_state(path: &Path, what: &str, lo: i64, hi: i64) -> SResult<Option<i64>> {
    if !path.exists() { return Ok(None); }
    let raw = fs::read_to_string(path)
        .map_err(|e| SafetyError(format!("cannot read {what} state {}: {e}; aborting", path.display())))?;
    let text = raw.trim();
    if text.is_empty() {
        return se(format!("{what} state {} is empty/corrupt; refusing to reset it (fail closed)", path.display()));
    }
    let value: i64 = text.parse().map_err(|_| SafetyError(
        format!("{what} state {} is corrupt ({:?}); refusing to reset it (fail closed)",
                path.display(), &text[..text.len().min(32)])))?;
    if !(lo..=hi).contains(&value) { return se(format!("{what} state {value} outside {lo}-{hi}; aborting")); }
    Ok(Some(value))
}

struct SeqStore { path: PathBuf, seq: u32 }
impl SeqStore {
    fn load(path: PathBuf) -> SResult<SeqStore> {
        let v = load_int_state(&path, "SEQ", 0, SEQ_LIMIT as i64 - 1)?;
        Ok(SeqStore { path, seq: v.unwrap_or(0) as u32 })
    }
    fn next(&mut self) -> SResult<u32> {
        self.seq += 1;
        if self.seq >= SEQ_LIMIT { return se("SEQ exhausted; IV Index update required, aborting"); }
        atomic_write(&self.path, self.seq.to_string().as_bytes())?;
        Ok(self.seq)
    }
}

struct TidStore { path: PathBuf, last: Option<u8> }
impl TidStore {
    fn load(path: PathBuf) -> SResult<TidStore> {
        let v = load_int_state(&path, "TID", 0, 0xff)?;
        Ok(TidStore { path, last: v.map(|x| x as u8) })
    }
    fn preview_next(&self) -> u8 { self.last.map(|l| l.wrapping_add(1)).unwrap_or(0) }
    fn next(&mut self) -> SResult<u8> {
        let t = self.preview_next();
        self.last = Some(t);
        atomic_write(&self.path, t.to_string().as_bytes())?;
        Ok(t)
    }
}

struct RateLimiter { path: PathBuf, kill_path: Option<PathBuf>, history: Vec<f64>, violations: Vec<f64> }
impl RateLimiter {
    fn load(path: PathBuf, kill_path: Option<PathBuf>) -> SResult<RateLimiter> {
        let (mut history, mut violations) = (Vec::new(), Vec::new());
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| SafetyError(
                format!("rate state {} corrupt/empty ({e}); refusing to reset it (fail closed)", path.display())))?;
            if raw.trim().is_empty() {
                return se(format!("rate state {} corrupt/empty (empty file); refusing to reset it (fail closed)", path.display()));
            }
            let data = parse_json(&raw).map_err(|e| SafetyError(
                format!("rate state {} corrupt/empty ({}); refusing to reset it (fail closed)", path.display(), e.0)))?;
            let check = |v: Option<&Json>, what: &str| -> SResult<Vec<f64>> {
                match v {
                    Some(Json::Arr(a)) => {
                        let mut out = Vec::new();
                        for t in a {
                            match t {
                                Json::Num(n) if n.is_finite() => out.push(*n),
                                _ => return se(format!("rate state {what} corrupt; refusing to reset it (fail closed)")),
                            }
                        }
                        Ok(out)
                    }
                    _ => se(format!("rate state {what} corrupt; refusing to reset it (fail closed)")),
                }
            };
            match &data {
                Json::Arr(_) => { history = check(Some(&data), "history")?; }
                Json::Obj(_) => {
                    history = check(data.get("history"), "history")?;
                    violations = check(data.get("violations"), "violations")?;
                }
                _ => return se(format!("rate state {} corrupt (not an object); refusing to reset it (fail closed)", path.display())),
            }
        }
        Ok(RateLimiter { path, kill_path, history, violations })
    }
    fn persist(&self) -> SResult<()> {
        let fmt = |v: &[f64]| v.iter().map(|t| format!("{t}")).collect::<Vec<_>>().join(", ");
        atomic_write(&self.path, format!("{{\"history\": [{}], \"violations\": [{}]}}",
                                         fmt(&self.history), fmt(&self.violations)).as_bytes())
    }
    fn violation(&mut self, now: f64, msg: String) -> SResult<()> {
        self.violations.push(now);
        self.persist()?;
        let recent = self.violations.iter().filter(|t| now - **t < VIOLATION_WINDOW_S).count();
        if recent >= VIOLATION_KILL_COUNT {
            if let Some(kill) = &self.kill_path {
                atomic_write(kill, format!("auto kill-switch: {recent} rate-limit violations within {VIOLATION_WINDOW_S}s at {now}\n").as_bytes())?;
                return se(format!("{msg}; {recent} violations in {VIOLATION_WINDOW_S}s -> auto kill-switch created ({}); investigate caller, then remove KILL manually", kill.display()));
            }
        }
        se(msg)
    }
    fn check_and_record(&mut self, now: f64) -> SResult<()> {
        if self.history.iter().chain(&self.violations).any(|t| *t > now + 60.0) {
            return se("rate state contains future timestamps; clock/state corrupt, aborting (fail closed)");
        }
        self.history.retain(|t| now - t < 86400.0);
        self.violations.retain(|t| now - t < VIOLATION_WINDOW_S);
        if let Some(last) = self.history.last() {
            if now - last < MIN_TOGGLE_INTERVAL_S {
                return self.violation(now, format!("rate limit: toggles too frequent (<{MIN_TOGGLE_INTERVAL_S}s); relay protection"));
            }
        }
        for (window, cap, label) in [(60.0, MAX_PER_MINUTE, "minute"),
                                     (3600.0, MAX_PER_HOUR, "hour"),
                                     (86400.0, MAX_PER_DAY, "day")] {
            if self.history.iter().filter(|t| now - **t < window).count() >= cap {
                return self.violation(now, format!("rate limit: >{cap} commands/{label}"));
            }
        }
        self.history.push(now);
        self.persist()
    }
}
fn now_unix() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

// ------------------------------------------------------------------ Raw HCI TX
const AF_BLUETOOTH: i32 = 31;
const BTPROTO_HCI: i32 = 1;
const HCI_CHANNEL_RAW: u16 = 0;
const SOL_HCI: i32 = 0;
const HCI_FILTER: i32 = 2;
const HCI_COMMAND_PKT: u8 = 0x01;
const HCI_EVENT_PKT: u8 = 0x04;
const EVT_CMD_COMPLETE: u8 = 0x0e;
const EVT_CMD_STATUS: u8 = 0x0f;
const OGF_LE: u16 = 0x08;
const OCF_LE_SET_RANDOM_ADDR: u16 = 0x0005;
const OCF_LE_SET_ADV_PARAMS: u16 = 0x0006;
const OCF_LE_SET_ADV_DATA: u16 = 0x0008;
const OCF_LE_SET_ADV_ENABLE: u16 = 0x000a;
const ADV_INTERVAL: u16 = 0x00a0; // 100 ms

fn hci_cmd(ocf: u16, params: &[u8]) -> Vec<u8> {
    let opcode = (OGF_LE << 10) | ocf;
    let mut v = vec![HCI_COMMAND_PKT];
    v.extend_from_slice(&opcode.to_le_bytes());
    v.push(params.len() as u8);
    v.extend_from_slice(params);
    v
}
fn build_adv_params(own_addr_type: u8) -> [u8; 15] {
    let mut p = [0u8; 15];
    p[0..2].copy_from_slice(&ADV_INTERVAL.to_le_bytes());
    p[2..4].copy_from_slice(&ADV_INTERVAL.to_le_bytes());
    p[4] = 0x03; // ADV_NONCONN_IND
    p[5] = own_addr_type;
    p[13] = 0x07; // channel map
    p
}
fn build_adv_data(ad: &[u8]) -> SResult<[u8; 32]> {
    if ad.is_empty() || ad.len() > 31 { return se(format!("AD data {}B outside 1-31 bytes", ad.len())); }
    let mut p = [0u8; 32];
    p[0] = ad.len() as u8;
    p[1..1 + ad.len()].copy_from_slice(ad);
    Ok(p)
}
fn parse_cmd_complete(data: &[u8], expected: u16) -> Option<u8> {
    if data.len() < 7 || data[0] != HCI_EVENT_PKT || data[1] != EVT_CMD_COMPLETE { return None; }
    if data[2] < 4 || data.len() < 3 + data[2] as usize { return None; }
    if u16::from_le_bytes([data[4], data[5]]) != expected { return None; }
    Some(data[6])
}
fn parse_cmd_status(data: &[u8], expected: u16) -> Option<u8> {
    if data.len() < 7 || data[0] != HCI_EVENT_PKT || data[1] != EVT_CMD_STATUS { return None; }
    if data[2] < 4 || data.len() < 3 + data[2] as usize { return None; }
    if u16::from_le_bytes([data[5], data[6]]) != expected { return None; }
    Some(data[3])
}
fn build_hci_filter() -> [u8; 16] {
    let mut f = [0u8; 16];
    let type_mask: u32 = 1 << HCI_EVENT_PKT;
    let event_mask0: u32 = (1 << EVT_CMD_COMPLETE) | (1 << EVT_CMD_STATUS);
    f[0..4].copy_from_slice(&type_mask.to_le_bytes());
    f[4..8].copy_from_slice(&event_mask0.to_le_bytes());
    f
}

// Signal safety: handler best-effort disables advertising, then exits.
static SIG_SOCK: AtomicI32 = AtomicI32::new(-1);
static SIG_ARMED: AtomicBool = AtomicBool::new(false);
extern "C" fn sig_handler(signum: i32) {
    let fd = SIG_SOCK.load(Ordering::SeqCst);
    if fd >= 0 && SIG_ARMED.load(Ordering::SeqCst) {
        let pkt = [HCI_COMMAND_PKT,
                   ((OGF_LE << 10 | OCF_LE_SET_ADV_ENABLE) & 0xff) as u8,
                   (((OGF_LE << 10 | OCF_LE_SET_ADV_ENABLE) >> 8) & 0xff) as u8,
                   0x01, 0x00];
        unsafe { send(fd, pkt.as_ptr(), pkt.len(), 0); }
    }
    unsafe { _exit(128 + signum) }
}

struct Advertiser {
    fd: i32,
    timeout: Duration,
    cleanup_armed: bool,
    old_handlers: Vec<(i32, usize)>,
}
impl Advertiser {
    fn new(dev_id: u16) -> SResult<Advertiser> {
        const SOCK_RAW: i32 = 3;
        let fd = unsafe { socket(AF_BLUETOOTH, SOCK_RAW, BTPROTO_HCI) };
        if fd < 0 { return Err(os_err("socket AF_BLUETOOTH")); }
        let adv = Advertiser { fd, timeout: Duration::from_secs(2),
                                   cleanup_armed: false, old_handlers: Vec::new() };
        let result = (|| -> SResult<()> {
            // sockaddr_hci { u16 family, u16 dev, u16 channel }
            let mut addr = [0u8; 6];
            addr[0..2].copy_from_slice(&(AF_BLUETOOTH as u16).to_le_bytes());
            addr[2..4].copy_from_slice(&dev_id.to_le_bytes());
            addr[4..6].copy_from_slice(&HCI_CHANNEL_RAW.to_le_bytes());
            if unsafe { bind(fd, addr.as_ptr(), 6) } != 0 {
                return Err(os_err(&format!("bind hci{dev_id} channel {HCI_CHANNEL_RAW}")));
            }
            let filter = build_hci_filter();
            if unsafe { setsockopt(fd, SOL_HCI, HCI_FILTER, filter.as_ptr(), 16) } != 0 {
                return Err(os_err("setsockopt HCI_FILTER"));
            }
            adv.set_recv_timeout(adv.timeout)?;
            Ok(())
        })();
        if let Err(e) = result { drop(adv); return Err(e); } // Drop closes fd once
        Ok(adv)
    }
    fn set_recv_timeout(&self, d: Duration) -> SResult<()> {
        const SOL_SOCKET: i32 = 1;
        const SO_RCVTIMEO: i32 = 20;
        // timeval {0,0} means block forever: clamp to >=1us
        let d = if d < Duration::from_micros(1) { Duration::from_micros(1) } else { d };
        let mut tv = [0u8; 16]; // struct timeval { i64 sec, i64 usec }
        tv[0..8].copy_from_slice(&(d.as_secs() as i64).to_le_bytes());
        tv[8..16].copy_from_slice(&(d.subsec_micros() as i64).to_le_bytes());
        if unsafe { setsockopt(self.fd, SOL_SOCKET, SO_RCVTIMEO, tv.as_ptr(), 16) } != 0 {
            return Err(os_err("setsockopt SO_RCVTIMEO"));
        }
        Ok(())
    }
    fn send_cmd(&self, ocf: u16, params: &[u8], timeout: Option<Duration>) -> SResult<()> {
        let opcode = (OGF_LE << 10) | ocf;
        let pkt = hci_cmd(ocf, params);
        if unsafe { send(self.fd, pkt.as_ptr(), pkt.len(), 0) } < 0 {
            return Err(os_err(&format!("HCI send opcode {opcode:#06x}")));
        }
        let deadline = Instant::now() + timeout.unwrap_or(self.timeout);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining < Duration::from_micros(1) {
                return se(format!("HCI watchdog timeout waiting Command Complete opcode {opcode:#06x} (bluetoothd contention?)"));
            }
            self.set_recv_timeout(remaining)?;
            let mut buf = [0u8; 1024];
            let n = unsafe { recv(self.fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                let e = errno();
                if e == 11 || e == 4 { // EAGAIN / EINTR: re-check deadline
                    if Instant::now() >= deadline {
                        return se(format!("HCI watchdog timeout waiting Command Complete opcode {opcode:#06x} (bluetoothd contention?)"));
                    }
                    continue;
                }
                return Err(os_err("HCI recv"));
            }
            let data = &buf[..n as usize];
            if let Some(cs) = parse_cmd_status(data, opcode) {
                if cs != 0 { return se(format!("HCI command opcode {opcode:#06x} Command Status {cs:#04x}; aborting")); }
                continue;
            }
            match parse_cmd_complete(data, opcode) {
                None => continue,
                Some(0) => return Ok(()),
                Some(status) => return se(format!(
                    "HCI command opcode {opcode:#06x} failed with status {status:#04x} (0x0C = Command Disallowed, likely bluetoothd contention); aborting")),
            }
        }
    }
    fn install_signal_handlers(&mut self) -> SResult<()> {
        const SIG_ERR: usize = usize::MAX;
        SIG_SOCK.store(self.fd, Ordering::SeqCst);
        for sig in [2i32, 15] { // SIGINT, SIGTERM
            let old = unsafe { signal(sig, sig_handler as *const () as usize) };
            if old == SIG_ERR {
                let e = os_err(&format!("signal({sig}) install"));
                self.restore_signal_handlers();
                return Err(e);
            }
            self.old_handlers.push((sig, old));
        }
        Ok(())
    }
    fn restore_signal_handlers(&mut self) {
        const SIG_ERR: usize = usize::MAX;
        // clear shared state BEFORE restoring/closing so handler can't use stale fd
        SIG_ARMED.store(false, Ordering::SeqCst);
        SIG_SOCK.store(-1, Ordering::SeqCst);
        for (sig, old) in self.old_handlers.drain(..) {
            if unsafe { signal(sig, old) } == SIG_ERR {
                eprintln!("CRITICAL: failed to restore signal handler {sig}");
            }
        }
    }
    fn advertise(&mut self, ad: &[u8], nrpa: bool) -> SResult<()> {
        if ad.len() > 31 { return se("AD data >31 bytes"); }
        self.install_signal_handlers()?;
        let result = (|| -> SResult<()> {
            let mut own_addr_type = 0x00u8;
            if nrpa {
                let mut addr = [0u8; 6];
                fs::File::open("/dev/urandom")
                    .and_then(|mut f| f.read_exact(&mut addr))
                    .map_err(|e| SafetyError(format!("urandom: {e}")))?;
                addr[5] &= 0x3f;
                if addr.iter().all(|b| *b == 0) { addr[0] = 1; }
                self.send_cmd(OCF_LE_SET_RANDOM_ADDR, &addr, None)?;
                own_addr_type = 0x01;
            }
            self.send_cmd(OCF_LE_SET_ADV_PARAMS, &build_adv_params(own_addr_type), None)?;
            self.send_cmd(OCF_LE_SET_ADV_DATA, &build_adv_data(ad)?, None)?;
            // Arm cleanup BEFORE enable.
            self.cleanup_armed = true;
            SIG_ARMED.store(true, Ordering::SeqCst);
            self.send_cmd(OCF_LE_SET_ADV_ENABLE, &[0x01], None)?;
            std::thread::sleep(Duration::from_millis(ADV_BURST_MS));
            Ok(())
        })();
        self.stop();
        self.restore_signal_handlers();
        result
    }
    fn stop(&mut self) {
        if !self.cleanup_armed { return; }
        if let Err(e) = self.send_cmd(OCF_LE_SET_ADV_ENABLE, &[0x00],
                                      Some(Duration::from_millis(500))) {
            eprintln!("CRITICAL: failed to disable BLE advertising ({e}); adapter may still be advertising - check manually");
        }
        self.cleanup_armed = false;
        SIG_ARMED.store(false, Ordering::SeqCst);
        if let Err(e) = self.set_recv_timeout(self.timeout) { eprintln!("CRITICAL: restore recv timeout failed ({e})"); }
    }
}
impl Drop for Advertiser {
    fn drop(&mut self) {
        self.stop();
        self.restore_signal_handlers(); // clears SIG_SOCK before close
        unsafe { close(self.fd) };
    }
}

fn transmit(ad: &[u8], dev_id: u16, nrpa: bool) -> SResult<()> {
    let mut last = String::new();
    for attempt in 0..MAX_ATTEMPTS {
        match Advertiser::new(dev_id).and_then(|mut a| a.advertise(ad, nrpa)) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last = e.0;
                if attempt + 1 < MAX_ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(300 * (1 << attempt)));
                }
            }
        }
    }
    se(format!("HCI transmit failed after {MAX_ATTEMPTS} attempts: {last}"))
}

// ------------------------------------------------------------------ self-test
fn self_test() -> SResult<()> {
    // SIG Mesh Profile v1.0.1 section 8.1/8.2 sample data
    let netkey: [u8; 16] = hex_decode("7dd7364cd842ad18c17c2b820c84c3d6").unwrap().try_into().unwrap();
    let appkey: [u8; 16] = hex_decode("63964771734fbd76e3b40519d1d94a48").unwrap().try_into().unwrap();
    let (nid, enc, privk) = k2(&netkey);
    assert_eq!(nid, 0x68);
    assert_eq!(hex_encode(&enc), "0953fa93e7caac9638f58820220a398e");
    assert_eq!(hex_encode(&privk), "8b84eedec100067d670971dd2aa700cf");
    assert_eq!(k4(&appkey), 0x26);
    assert_eq!(hex_encode(&s1(b"test")), "b73cefbd641ef2ea598c2b6efb62f79c");
    // Full PDU: spec Message #21
    let pdu = build_network_pdu(&netkey, &appkey, 0x12345677, 0x07080a, 0x1234, 0xc105,
                                &hex_decode("d50a0048656c6c6f").unwrap(), 3)?;
    assert_eq!(hex_encode(&pdu), "e84e8fbe003f58a4d61157bb76352ea6307eebfe0f30b83500e9");
    // MiOT payload (verified live 2026-12-27)
    assert_eq!(hex_encode(&miot_switch_payload(false, 2, true, 2, 1)?), "c38f030201000000000201");
    assert_eq!(hex_encode(&miot_switch_payload(false, 2, false, 2, 1)?), "c48f030201000000000201");
    assert_eq!(hex_encode(&miot_switch_payload(true, 3, false, 2, 1)?), "c48f030201010000000301");
    assert_eq!(hex_encode(&generic_onoff_payload(false, 1, false)), "82030001");
    // Payload / TTL validation
    assert!(build_network_pdu(&netkey, &appkey, 0, 1, 0x7e88, 0x18, &[], 3).is_err());
    assert!(build_network_pdu(&netkey, &appkey, 0, 1, 0x7e88, 0x18, &[0u8; 12], 3).is_err());
    for bad in [1i64, -1, 128] { assert!(validate_ttl(bad).is_err()); }
    assert_eq!(validate_ttl(0)?, 0);
    assert_eq!(validate_ttl(127)?, 127);
    // HCI framing
    assert_eq!(build_adv_params(0).len(), 15);
    assert_eq!(&build_adv_params(0)[..4], &[0xa0, 0x00, 0xa0, 0x00]);
    assert_eq!(build_adv_data(&[2, 0x2a, 0])?.len(), 32);
    for (ocf, params, total) in [
        (OCF_LE_SET_ADV_PARAMS, build_adv_params(0).to_vec(), 4 + 15),
        (OCF_LE_SET_ADV_DATA, build_adv_data(&[2, 0x2a, 0])?.to_vec(), 4 + 32),
        (OCF_LE_SET_ADV_ENABLE, vec![1u8], 4 + 1),
        (OCF_LE_SET_RANDOM_ADDR, vec![0u8; 6], 4 + 6),
    ] {
        let pkt = hci_cmd(ocf, &params);
        assert_eq!(pkt.len(), total);
        assert_eq!(pkt[0], HCI_COMMAND_PKT);
        assert_eq!(pkt[3] as usize, params.len());
        assert_eq!(u16::from_le_bytes([pkt[1], pkt[2]]), (OGF_LE << 10) | ocf);
    }
    let opcode = (OGF_LE << 10) | OCF_LE_SET_ADV_ENABLE;
    let mut ok = vec![0x04, 0x0e, 4, 1];
    ok.extend_from_slice(&opcode.to_le_bytes()); ok.push(0);
    let mut err = ok.clone(); *err.last_mut().unwrap() = 0x0c;
    assert_eq!(parse_cmd_complete(&ok, opcode), Some(0));
    assert_eq!(parse_cmd_complete(&err, opcode), Some(0x0c));
    assert_eq!(parse_cmd_complete(&ok, opcode ^ 1), None);
    assert_eq!(parse_cmd_complete(&[0x04, 0x0e, 4], opcode), None);
    assert_eq!(build_hci_filter().len(), 16);
    let mut cs_ok = vec![0x04, 0x0f, 4, 0x00, 1];
    cs_ok.extend_from_slice(&opcode.to_le_bytes());
    let mut cs_err = cs_ok.clone(); cs_err[3] = 0x0c;
    assert_eq!(parse_cmd_status(&cs_ok, opcode), Some(0));
    assert_eq!(parse_cmd_status(&cs_err, opcode), Some(0x0c));
    assert_eq!(parse_cmd_status(&cs_ok, opcode ^ 1), None);
    assert_eq!(parse_cmd_status(&ok, opcode), None);
    // validate_config
    let good = parse_json(&format!(
        "{{\"netkey\":\"{}\",\"appkey\":\"{}\",\"dst\":24,\"src\":32392,\"iv_index\":0}}",
        "00".repeat(16), "11".repeat(16)))?;
    let c = validate_config(&good)?;
    assert_eq!((c.dst, c.src, c.iv), (0x18, 0x7e88, 0));
    for bad in [
        format!("{{\"netkey\":\"{}\",\"appkey\":\"{}\",\"dst\":true,\"iv_index\":0}}", "00".repeat(16), "11".repeat(16)),
        format!("{{\"netkey\":\"{}\",\"appkey\":\"{}\",\"dst\":24,\"iv_index\":true}}", "00".repeat(16), "11".repeat(16)),
        format!("{{\"netkey\":\"{}\",\"appkey\":\"{}\",\"dst\":\"zzz\",\"iv_index\":0}}", "00".repeat(16), "11".repeat(16)),
        format!("{{\"netkey\":\"{}\",\"appkey\":\"{}\",\"dst\":24,\"src\":null,\"iv_index\":0}}", "00".repeat(16), "11".repeat(16)),
    ] {
        assert!(validate_config(&parse_json(&bad)?).is_err());
    }
    // State safeguards in a temp dir
    let td = std::env::temp_dir().join(format!("xiaomi-mesh-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&td);
    fs::create_dir_all(&td).map_err(|e| SafetyError(e.to_string()))?;
    let result = (|| -> SResult<()> {
        let p = td.join("seq.txt");
        atomic_write(&p, b"41")?;
        assert_eq!(fs::read_to_string(&p).unwrap(), "41");
        assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o077, 0);
        let mut store = SeqStore::load(p.clone())?;
        assert_eq!(store.seq, 41);
        assert_eq!(store.next()?, 42);
        assert_eq!(SeqStore::load(p.clone())?.seq, 42);
        for corrupt in ["", "garbage", "-5", "999999999"] {
            fs::write(&p, corrupt).unwrap();
            assert!(SeqStore::load(p.clone()).is_err(), "SEQ {corrupt:?} not rejected");
        }
        let tp = td.join("tid.txt");
        let mut tids = TidStore::load(tp.clone())?;
        assert_eq!(tids.preview_next(), 0);
        assert_eq!(tids.next()?, 0);
        assert_eq!(TidStore::load(tp.clone())?.next()?, 1);
        fs::write(&tp, "").unwrap();
        assert!(TidStore::load(tp.clone()).is_err());
        let rp = td.join("rate.json");
        for corrupt in ["", "{broken", "{\"history\":\"x\"}", "[1,\"x\"]"] {
            fs::write(&rp, corrupt).unwrap();
            assert!(RateLimiter::load(rp.clone(), None).is_err(), "rate {corrupt:?} not rejected");
        }
        let t0 = 1_000_000.0f64;
        fs::remove_file(&rp).unwrap();
        let mut rl = RateLimiter::load(rp.clone(), Some(td.join("KILL")))?;
        for i in 0..6 { rl.check_and_record(t0 + i as f64 * 3.0)?; }
        assert!(rl.check_and_record(t0 + 18.0).is_err());
        assert_eq!(RateLimiter::load(rp.clone(), None)?.history.len(), 6);
        fs::remove_file(&rp).unwrap();
        let mut rl = RateLimiter::load(rp.clone(), None)?;
        for i in 0..20 { rl.check_and_record(t0 + i as f64 * 170.0)?; }
        assert!(rl.check_and_record(t0 + 20.0 * 170.0).is_err());
        fs::remove_file(&rp).unwrap();
        let mut rl = RateLimiter::load(rp.clone(), None)?;
        for i in 0..60 { rl.check_and_record(t0 + i as f64 * 1400.0)?; }
        assert!(rl.check_and_record(t0 + 60.0 * 1400.0).is_err());
        fs::remove_file(&rp).unwrap();
        let kill = td.join("KILL");
        let mut rl = RateLimiter::load(rp.clone(), Some(kill.clone()))?;
        rl.check_and_record(t0)?;
        for _ in 0..3 { assert!(rl.check_and_record(t0 + 0.5).is_err()); }
        assert!(kill.exists(), "auto kill-switch not created");
        let bad_cfg = parse_json("{\"kill_switch_file\":\"\"}")?;
        assert!(kill_switch_paths(&bad_cfg, &td).is_err());
        assert!(kill_switch_paths(&parse_json("{}")?, &td)?.contains(&td.join("KILL")));
        let _lock = StateLock::acquire(&td)?;
        assert!(StateLock::acquire(&td).is_err(), "second lock not rejected");
        Ok(())
    })();
    let _ = fs::remove_dir_all(&td);
    result?;
    println!("self-test OK (Rust, zero dependencies)");
    println!("  k2/k4/s1 vectors + full Network PDU (spec msg #21) match");
    println!("  MiOT payload + HCI framing/event parsing + payload/TTL validation OK");
    println!("  SEQ/TID/rate fail-closed, caps, auto-KILL, flock OK");
    Ok(())
}

// ------------------------------------------------------------------ main
struct Args {
    config: String, state_dir: Option<String>, on: bool, off: bool,
    ack: bool, miot: bool, tid: Option<u8>, ttl: i64, nrpa: bool,
    send: bool, self_test: bool, dev: u16,
}
fn parse_args() -> SResult<Args> {
    let mut a = Args { config: "config.json".into(), state_dir: None, on: false,
                       off: false, ack: false, miot: false, tid: None, ttl: 3,
                       nrpa: false, send: false, self_test: false, dev: 0 };
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    let mut unknown: HashMap<String, ()> = HashMap::new();
    while i < argv.len() {
        let arg = argv[i].as_str();
        let mut value = || -> SResult<String> {
            i += 1;
            argv.get(i).cloned().ok_or_else(|| SafetyError(format!("{arg} requires a value")))
        };
        match arg {
            "--config" => a.config = value()?,
            "--state-dir" => a.state_dir = Some(value()?),
            "--on" => a.on = true,
            "--off" => a.off = true,
            "--ack" => a.ack = true,
            "--miot" => a.miot = true,
            "--tid" => {
                let v: i64 = value()?.parse().map_err(|_| SafetyError("--tid not a number".into()))?;
                if !(0..=255).contains(&v) { return se(format!("--tid {v} outside 0-255")); }
                a.tid = Some(v as u8);
            }
            "--ttl" => a.ttl = value()?.parse().map_err(|_| SafetyError("--ttl not a number".into()))?,
            "--nrpa" => a.nrpa = true,
            "--allow-software-aes" => {} // accepted for CLI compat; Rust AES is built-in
            "--send" => a.send = true,
            "--self-test" => a.self_test = true,
            "--dev" => a.dev = value()?.parse().map_err(|_| SafetyError("--dev not a number".into()))?,
            "-h" | "--help" => {
                println!("usage: xiaomi-mesh [--config PATH] [--state-dir ABS] (--on|--off) [--miot] [--ack] [--tid N] [--ttl N] [--nrpa] [--dev N] [--send] | --self-test");
                println!("dry-run is the default; --send transmits via Raw HCI");
                std::process::exit(0);
            }
            other => { unknown.insert(other.to_string(), ()); }
        }
        i += 1;
    }
    if let Some(u) = unknown.keys().next() { return se(format!("unknown argument {u}")); }
    Ok(a)
}

fn run() -> SResult<()> {
    let args = parse_args()?;
    if args.self_test { return self_test(); }
    if args.on == args.off { return se("specify exactly one of --on/--off"); }
    let ttl = validate_ttl(args.ttl)?;
    let state_dir = PathBuf::from(args.state_dir.clone().unwrap_or_else(|| ".".into()));
    if args.send {
        match &args.state_dir {
            Some(d) if Path::new(d).is_absolute() => {}
            _ => return se("--send requires an explicit absolute --state-dir (refusing implicit/relative state location)"),
        }
        if !state_dir.is_dir() {
            return se(format!("--state-dir {} is not a directory", state_dir.display()));
        }
        let mode = fs::metadata(&args.config).map(|m| m.permissions().mode())
            .map_err(|e| SafetyError(format!("config {}: {e}", args.config)))?;
        if mode & 0o077 != 0 {
            return se(format!("config {} mode {:o} is group/world accessible; chmod 600 it before --send",
                              args.config, mode & 0o777));
        }
    }
    let cfg_text = fs::read_to_string(&args.config)
        .map_err(|e| SafetyError(format!("config {}: {e}", args.config)))?;
    let cfg = parse_json(&cfg_text)?;
    let c = validate_config(&cfg)?;
    let payload_for = |tid: u8| -> SResult<Vec<u8>> {
        if args.miot { miot_switch_payload(args.on, tid, args.ack, 2, 1) }
        else { Ok(generic_onoff_payload(args.on, tid, args.ack)) }
    };
    if !args.send {
        let seq_store = SeqStore::load(state_dir.join("seq.txt"))?;
        let tid_store = TidStore::load(state_dir.join("tid.txt"))?;
        let tid = args.tid.unwrap_or_else(|| tid_store.preview_next());
        let seq = seq_store.seq + 1;
        let payload = payload_for(tid)?;
        let pdu = build_network_pdu(&c.netkey, &c.appkey, c.iv, seq, c.src, c.dst, &payload, ttl)?;
        let mut ad = vec![(pdu.len() + 1) as u8, 0x2a];
        ad.extend_from_slice(&pdu);
        println!("DRY-RUN (no transmit; add --send to send)");
        for p in kill_switch_paths(&cfg, &state_dir)? {
            if p.exists() {
                println!("  WARNING: kill-switch present ({}); --send would be refused", p.display());
            }
        }
        println!("  SRC={:#06x} DST={:#06x} IV={} SEQ(preview)={} TID={} TTL={}",
                 c.src, c.dst, c.iv, seq, tid, ttl);
        println!("  access={}\n  network_pdu={}\n  ad_data={}",
                 hex_encode(&payload), hex_encode(&pdu), hex_encode(&ad));
        return Ok(());
    }
    // transmit: lock -> kill -> rate -> TID/SEQ persist -> TX
    let _lock = StateLock::acquire(&state_dir)?;
    check_kill_switch(&cfg, &state_dir)?;
    let mut rate = RateLimiter::load(state_dir.join("rate.json"), Some(state_dir.join("KILL")))?;
    let mut tid_store = TidStore::load(state_dir.join("tid.txt"))?;
    let mut seq_store = SeqStore::load(state_dir.join("seq.txt"))?;
    rate.check_and_record(now_unix())?;
    let tid = match args.tid { Some(t) => t, None => tid_store.next()? };
    let seq = seq_store.next()?;
    let payload = payload_for(tid)?;
    let pdu = build_network_pdu(&c.netkey, &c.appkey, c.iv, seq, c.src, c.dst, &payload, ttl)?;
    let mut ad = vec![(pdu.len() + 1) as u8, 0x2a];
    ad.extend_from_slice(&pdu);
    transmit(&ad, args.dev, args.nrpa)?;
    println!("sent {} SEQ={} TID={} pdu={}", if args.on { "ON" } else { "OFF" },
             seq, tid, hex_encode(&pdu));
    println!("confirm via passive status/power broadcast; do not blind-repeat");
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("SAFETY ABORT: {e}");
        std::process::exit(2);
    }
}
