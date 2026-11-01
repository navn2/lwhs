#!/usr/bin/env python3
"""
direct_attacks.py - attacks that talk straight to the SERVER board.

  python3 direct_attacks.py HOST PORT wrong-psk
  python3 direct_attacks.py HOST PORT unknown-id
  python3 direct_attacks.py HOST PORT fuzz [N]       (default N = 1000)
  python3 direct_attacks.py HOST PORT legit          (sanity check: should succeed)

Pass conditions:
  wrong-psk   server closes after our ClientFinished (its MAC check fails)
  unknown-id  server closes without sending a ServerHello
  fuzz        server never crashes: a legit handshake still works every 100
              inputs and at the end
"""
import os
import random
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import lwhs_ref as L  # noqa: E402


def connect(host, port):
    s = socket.create_connection((host, port), timeout=5)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def closed_by_peer(s) -> bool:
    try:
        return s.recv(1) == b""
    except (ConnectionResetError, socket.timeout):
        return True
    except OSError:
        return True


def legit(host, port) -> bool:
    try:
        with connect(host, port) as s:
            L.start_handshake(s)
            sess = L.client_handshake(s)
            sess.send(b"ping")
            sess.recv()                      # any authentic reply proves the session works
            return True
    except Exception as e:
        print("legit handshake failed:", e)
        return False


def wrong_psk(host, port):
    """Do the handshake with the wrong PSK but IGNORE the server's MAC check, so the
    server's own check of ClientFinished is what gets tested."""
    bad = bytes(32)
    with connect(host, port) as s:
        L.start_handshake(s)
        priv, nonce = os.urandom(32), os.urandom(16)
        ch = L.build_ch(L.CLIENT_ID, nonce, L.x25519_pub(priv))
        L.send_frame(s, ch)
        sh = L.recv_frame(s)
        k = L.key_schedule(L.x25519_shared(priv, sh[21:53]), bad, ch, sh)
        L.send_frame(s, bytes([L.T_CF]) + k["mac_c"])
        ok = closed_by_peer(s)
    print("wrong-psk:", "PASS - server rejected ClientFinished" if ok else "FAIL")
    return ok


def unknown_id(host, port):
    with connect(host, port) as s:
        L.start_handshake(s)
        ch = L.build_ch(0xDEADBEEF, os.urandom(16), L.x25519_pub(os.urandom(32)))
        L.send_frame(s, ch)
        ok = closed_by_peer(s)
    print("unknown-id:", "PASS - server closed without a ServerHello" if ok else "FAIL")
    return ok


def fuzz(host, port, n):
    rnd = random.Random(1234)          # fixed seed, so a crash can be reproduced
    for i in range(n):
        try:
            with connect(host, port) as s:
                L.start_handshake(s)
                kind = rnd.randrange(4)
                if kind == 0:          # random length + random bytes
                    s.sendall(os.urandom(rnd.randrange(1, 200)))
                elif kind == 1:        # valid frame header, random body
                    body = os.urandom(rnd.randrange(0, 120))
                    L.send_frame(s, body)
                elif kind == 2:        # a length that lies (claims more than sent)
                    s.sendall(struct.pack(">H", rnd.randrange(60, 65535)) + os.urandom(10))
                else:                  # a real ClientHello with one random byte changed
                    ch = bytearray(L.build_ch(L.CLIENT_ID, os.urandom(16),
                                              L.x25519_pub(os.urandom(32))))
                    ch[rnd.randrange(len(ch))] ^= 1 << rnd.randrange(8)
                    L.send_frame(s, bytes(ch))
                s.settimeout(0.5)
                try:
                    s.recv(100)
                except (socket.timeout, OSError):
                    pass
        except OSError:
            pass
        if (i + 1) % 100 == 0:
            alive = legit(host, port)
            print(f"fuzz: {i + 1}/{n} inputs, server alive: {alive}", flush=True)
            if not alive:
                print("fuzz: FAIL - server stopped responding (check its serial log)")
                return False
            time.sleep(0.2)
    ok = legit(host, port)
    print("fuzz:", "PASS - no crash" if ok else "FAIL")
    return ok


def main():
    host, port, what = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    if what == "legit":
        print("legit:", "PASS" if legit(host, port) else "FAIL")
    elif what == "wrong-psk":
        wrong_psk(host, port)
    elif what == "unknown-id":
        unknown_id(host, port)
    elif what == "fuzz":
        fuzz(host, port, int(sys.argv[4]) if len(sys.argv) > 4 else 1000)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
