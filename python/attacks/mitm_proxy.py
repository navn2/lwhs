#!/usr/bin/env python3
"""
mitm_proxy.py - sits between the client board and the server board.

Point the CLIENT firmware at the laptop (CONFIG_LWHS_SERVER_IP = laptop IP),
run this proxy, and it forwards everything to the real server, optionally
attacking the traffic.

  python3 mitm_proxy.py --listen 5000 --server 192.168.43.100:5000 --attack none
  python3 mitm_proxy.py ... --attack swapkeys     # classic MITM: replace both ECDH keys
  python3 mitm_proxy.py ... --attack flip-sh      # flip one bit in ServerHello
  python3 mitm_proxy.py ... --attack flip-record  # flip one bit in the first data record
  python3 mitm_proxy.py ... --attack replay       # send the first data record twice
  python3 mitm_proxy.py ... --attack replay-hello # after a session, replay its CH + CF

Expected results (pass conditions):
  none          handshake succeeds (proves the proxy itself is transparent)
  swapkeys      client aborts: server MAC mismatch
  flip-sh       client aborts: server MAC mismatch
  flip-record   server drops the record: GCM tag failure, session closes
  replay        server rejects the duplicate: replay / sequence error
  replay-hello  server aborts at ClientFinished: client MAC mismatch
"""
import argparse
import os
import socket
import struct
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import lwhs_ref as L  # noqa: E402


def log(*a):
    print("[proxy]", *a, flush=True)


def relay_ping_phase(cli, srv):
    """Forward the 1-byte 'P' pings and the final 'H' unchanged."""
    while True:
        b = L.recv_exact(cli, 1)
        srv.sendall(b)
        if b == b"P":
            cli.sendall(L.recv_exact(srv, 1))
        elif b == b"H":
            return


def flip(frame: bytes, index: int) -> bytes:
    f = bytearray(frame)
    f[index] ^= 0x01
    return bytes(f)


class Session:
    def __init__(self, attack):
        self.attack = attack
        self.c2s = []   # frames client -> server, as received
        self.s2c = []
        self.atk_priv = os.urandom(32)

    def on_c2s(self, i, f):
        self.c2s.append(f)
        if self.attack == "swapkeys" and i == 0:          # ClientHello: replace client key
            f = f[:22] + L.x25519_pub(self.atk_priv)
            log("swapped client ECDH key in ClientHello")
        if self.attack == "flip-record" and i == 2:       # first record after CF
            f = flip(f, 12)
            log("flipped one ciphertext bit in the first record")
        if self.attack == "replay" and i == 2:
            log("sending the first record twice")
            return [f, f]
        return [f]

    def on_s2c(self, i, f):
        self.s2c.append(f)
        if self.attack == "swapkeys" and i == 0:          # ServerHello: replace server key
            f = f[:21] + L.x25519_pub(self.atk_priv) + f[53:]
            log("swapped server ECDH key in ServerHello")
        if self.attack == "flip-sh" and i == 0:
            f = flip(f, 30)
            log("flipped one bit of the server's public key")
        return [f]


def pump(src, dst, hook, name):
    i = 0
    try:
        while True:
            f = L.recv_frame(src)
            for out in hook(i, f):
                L.send_frame(dst, out)
            i += 1
    except (ConnectionError, OSError):
        log(f"{name}: connection closed after {i} frame(s)")
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def replay_hello(server_addr, sess):
    if len(sess.c2s) < 2:
        log("replay-hello: nothing captured")
        return
    ch, cf = sess.c2s[0], sess.c2s[1]
    with socket.create_connection(server_addr, timeout=5) as s:
        L.start_handshake(s)
        L.send_frame(s, ch)
        L.recv_frame(s)                     # a fresh ServerHello (new server nonce + key)
        L.send_frame(s, cf)                 # the OLD ClientFinished
        try:
            data = s.recv(1)
            ok = data == b""
        except (ConnectionResetError, socket.timeout):
            ok = True
        log("replay-hello:", "PASS - server rejected the replayed handshake" if ok
            else "FAIL - server kept the connection")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", type=int, default=5000)
    ap.add_argument("--server", required=True, help="real server ip:port")
    ap.add_argument("--attack", default="none",
                    choices=["none", "swapkeys", "flip-sh", "flip-record", "replay", "replay-hello"])
    ap.add_argument("--once", action="store_true", help="handle one connection and exit")
    a = ap.parse_args()
    host, port = a.server.split(":")
    server_addr = (host, int(port))

    ls = socket.create_server(("0.0.0.0", a.listen))
    log(f"listening on :{a.listen} -> {a.server}, attack={a.attack}")
    while True:
        cli, addr = ls.accept()
        srv = socket.create_connection(server_addr)
        for s in (cli, srv):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        log(f"client {addr[0]} connected")
        sess = Session(a.attack)
        try:
            relay_ping_phase(cli, srv)
        except ConnectionError:
            continue
        t1 = threading.Thread(target=pump, args=(cli, srv, sess.on_c2s, "client->server"))
        t2 = threading.Thread(target=pump, args=(srv, cli, sess.on_s2c, "server->client"))
        t1.start(); t2.start(); t1.join(); t2.join()
        cli.close(); srv.close()
        if a.attack == "replay-hello":
            replay_hello(server_addr, sess)
        if a.once:
            break


if __name__ == "__main__":
    main()
