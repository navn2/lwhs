#!/usr/bin/env python3
"""
lwhs_ref.py - Python reference implementation of the LWHS protocol.

Three jobs:
  1. `python3 lwhs_ref.py vectors`          print test vectors (fixed inputs)
  2. `python3 lwhs_ref.py server PORT`      run a reference server
  3. `python3 lwhs_ref.py client HOST PORT` run a reference client

Needs:  pip install cryptography
The C code on the ESP32 must produce byte-for-byte the same values.
"""
import hashlib
import hmac
import os
import socket
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import (
    Encoding, PublicFormat)

# ---- Protocol constants (must match lwhs.h) ----
VERSION = 0x01
T_CH, T_SH, T_CF = 0x01, 0x02, 0x03
CH_LEN, SH_LEN, SH_BODY_LEN, CF_LEN = 54, 69, 53, 17
MAC_LEN = 16

# ---- Demo provisioning (same values are flashed into the ESP32s) ----
CLIENT_ID = 0x00000001
SERVER_ID = 0x00000100
PSK_TABLE = {CLIENT_ID: bytes(range(0x40, 0x60))}   # 32-byte PSK per device


# ---------------------------------------------------------------- crypto
def x25519_pub(priv: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw)


def x25519_shared(priv: bytes, peer_pub: bytes) -> bytes:
    ss = X25519PrivateKey.from_private_bytes(priv).exchange(
        X25519PublicKey.from_public_bytes(peer_pub))
    if ss == bytes(32):
        raise ValueError("all-zero shared secret (bad peer key)")
    return ss


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def key_schedule(ss: bytes, psk: bytes, ch: bytes, sh: bytes) -> dict:
    """sh may be the 53-byte body or the full 69-byte message."""
    th1 = hashlib.sha256(ch + sh[:SH_BODY_LEN]).digest()
    prk = hkdf_extract(psk, ss)
    k_sf = hkdf_expand(prk, b"lwhs s fin" + th1, 32)
    k_cf = hkdf_expand(prk, b"lwhs c fin" + th1, 32)
    mac_s = hmac.new(k_sf, th1, hashlib.sha256).digest()[:MAC_LEN]
    k = dict(th1=th1, prk=prk, k_sf=k_sf, k_cf=k_cf, mac_s=mac_s)
    if len(sh) == SH_LEN:
        th2 = hashlib.sha256(ch + sh).digest()
        mac_c = hmac.new(k_cf, th2, hashlib.sha256).digest()[:MAC_LEN]
        c2s = hkdf_expand(prk, b"lwhs c2s" + th2, 28)
        s2c = hkdf_expand(prk, b"lwhs s2c" + th2, 28)
        k.update(th2=th2, mac_c=mac_c,
                 k_c2s=c2s[:16], iv_c2s=c2s[16:],
                 k_s2c=s2c[:16], iv_s2c=s2c[16:])
    return k


# ---------------------------------------------------------------- messages
def build_ch(cid: int, nonce: bytes, pub: bytes) -> bytes:
    return struct.pack(">BBI", T_CH, VERSION, cid) + nonce + pub


def parse_ch(m: bytes):
    if len(m) != CH_LEN or m[0] != T_CH or m[1] != VERSION:
        raise ValueError("bad ClientHello")
    return struct.unpack(">I", m[2:6])[0], m[6:22], m[22:54]


def build_sh_body(sid: int, nonce: bytes, pub: bytes) -> bytes:
    return struct.pack(">BI", T_SH, sid) + nonce + pub


def parse_sh(m: bytes):
    if len(m) != SH_LEN or m[0] != T_SH:
        raise ValueError("bad ServerHello")
    return struct.unpack(">I", m[1:5])[0], m[5:21], m[21:53], m[53:69]


# ---------------------------------------------------------------- framing
def send_frame(sock, data: bytes):
    sock.sendall(struct.pack(">H", len(data)) + data)


def recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def recv_frame(sock) -> bytes:
    (n,) = struct.unpack(">H", recv_exact(sock, 2))
    return recv_exact(sock, n)


# ---------------------------------------------------------------- records
class Session:
    def __init__(self, sock, tx_key, tx_iv, rx_key, rx_iv):
        self.sock, self.tx, self.rx = sock, AESGCM(tx_key), AESGCM(rx_key)
        self.tx_iv, self.rx_iv = tx_iv, rx_iv
        self.tx_seq = self.rx_seq = 0

    @staticmethod
    def _nonce(iv: bytes, seq: int) -> bytes:
        return bytes(a ^ b for a, b in zip(iv, b"\x00" * 4 + struct.pack(">Q", seq)))

    def send(self, data: bytes):
        hdr = struct.pack(">QH", self.tx_seq, len(data))
        ct = self.tx.encrypt(self._nonce(self.tx_iv, self.tx_seq), data, hdr)
        send_frame(self.sock, hdr + ct)          # ct already ends with the 16-byte tag
        self.tx_seq += 1

    def recv(self) -> bytes:
        f = recv_frame(self.sock)
        seq, n = struct.unpack(">QH", f[:10])
        if seq != self.rx_seq:
            raise ValueError("replay / out-of-order record")
        if len(f) != 10 + n + 16:
            raise ValueError("bad record length")
        pt = self.rx.decrypt(self._nonce(self.rx_iv, seq), f[10:], f[:10])
        self.rx_seq += 1
        return pt


# ---------------------------------------------------------------- handshake
def start_handshake(sock):
    """Firmware protocol: optional 1-byte 'P' pings, then 'H' starts the handshake."""
    sock.sendall(b"H")


def wait_for_start(sock):
    """Server side of the ping phase: echo 'P' bytes until 'H' arrives."""
    while True:
        b = recv_exact(sock, 1)
        if b == b"P":
            sock.sendall(b)
        elif b == b"H":
            return
        else:
            raise ValueError("bad start byte")


def client_handshake(sock, cid=CLIENT_ID, sid=SERVER_ID, psk=None) -> Session:
    psk = psk or PSK_TABLE[cid]
    priv, nonce = os.urandom(32), os.urandom(16)
    ch = build_ch(cid, nonce, x25519_pub(priv))
    send_frame(sock, ch)
    sh = recv_frame(sock)
    got_sid, _, s_pub, mac_s = parse_sh(sh)
    if got_sid != sid:
        raise ValueError("unexpected server ID")
    k = key_schedule(x25519_shared(priv, s_pub), psk, ch, sh)
    if not hmac.compare_digest(k["mac_s"], mac_s):
        raise ValueError("server MAC mismatch (wrong PSK or tampering)")
    send_frame(sock, bytes([T_CF]) + k["mac_c"])
    return Session(sock, k["k_c2s"], k["iv_c2s"], k["k_s2c"], k["iv_s2c"])


def server_handshake(sock, sid=SERVER_ID, table=None) -> Session:
    table = table or PSK_TABLE
    ch = recv_frame(sock)
    cid, _, c_pub = parse_ch(ch)
    if cid not in table:
        raise ValueError("unknown client ID")
    priv, nonce = os.urandom(32), os.urandom(16)
    body = build_sh_body(sid, nonce, x25519_pub(priv))
    k = key_schedule(x25519_shared(priv, c_pub), table[cid], ch, body)
    sh = body + k["mac_s"]
    k = key_schedule(x25519_shared(priv, c_pub), table[cid], ch, sh)
    send_frame(sock, sh)
    cf = recv_frame(sock)
    if len(cf) != CF_LEN or cf[0] != T_CF or not hmac.compare_digest(cf[1:], k["mac_c"]):
        raise ValueError("client MAC mismatch (wrong PSK or tampering)")
    return Session(sock, k["k_s2c"], k["iv_s2c"], k["k_c2s"], k["iv_c2s"])


# ---------------------------------------------------------------- test vectors
VEC = dict(
    client_priv=bytes(range(0x01, 0x21)),
    server_priv=bytes(range(0x21, 0x41)),
    psk=bytes(range(0x40, 0x60)),
    client_nonce=bytes([0xA0 + i for i in range(16)]),
    server_nonce=bytes([0xB0 + i for i in range(16)]),
)


def vectors() -> dict:
    v = dict(VEC)
    v["client_pub"] = x25519_pub(v["client_priv"])
    v["server_pub"] = x25519_pub(v["server_priv"])
    v["ch"] = build_ch(CLIENT_ID, v["client_nonce"], v["client_pub"])
    body = build_sh_body(SERVER_ID, v["server_nonce"], v["server_pub"])
    v["ss"] = x25519_shared(v["client_priv"], v["server_pub"])
    assert v["ss"] == x25519_shared(v["server_priv"], v["client_pub"])
    mac_s = key_schedule(v["ss"], v["psk"], v["ch"], body)["mac_s"]
    v["sh"] = body + mac_s
    v.update(key_schedule(v["ss"], v["psk"], v["ch"], v["sh"]))
    # one record: client -> server, seq 0, "hello"
    hdr = struct.pack(">QH", 0, 5)
    v["rec0_c2s"] = hdr + AESGCM(v["k_c2s"]).encrypt(
        Session._nonce(v["iv_c2s"], 0), b"hello", hdr)
    return v


ORDER = ["client_priv", "server_priv", "psk", "client_nonce", "server_nonce",
         "client_pub", "server_pub", "ss", "ch", "sh", "th1", "th2", "prk",
         "k_sf", "k_cf", "mac_s", "mac_c", "k_c2s", "iv_c2s", "k_s2c", "iv_s2c",
         "rec0_c2s"]


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "vectors"
    if cmd == "vectors":
        v = vectors()
        for name in ORDER:
            print(f"{name:13s} {v[name].hex()}")
    elif cmd == "server":
        port = int(sys.argv[2])
        srv = socket.create_server(("0.0.0.0", port))
        print(f"reference server on :{port}")
        while True:
            conn, addr = srv.accept()
            try:
                wait_for_start(conn)
                s = server_handshake(conn)
                msg = s.recv()
                print(f"{addr[0]}: handshake OK, got {msg!r}")
                s.send(b"echo:" + msg)
            except Exception as e:
                print(f"{addr[0]}: ABORT - {e}")
            finally:
                conn.close()
    elif cmd == "client":
        host, port = sys.argv[2], int(sys.argv[3])
        with socket.create_connection((host, port)) as sock:
            start_handshake(sock)
            s = client_handshake(sock)
            s.send(b"hello from python")
            print("handshake OK, reply:", s.recv())
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
