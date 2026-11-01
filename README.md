# LWHS - Lightweight authenticated handshake for ESP32

X25519 + HKDF + AES-128-GCM handshake for pre-provisioned IoT nodes, benchmarked
against mbedTLS TLS (certificate and PSK modes) on the same hardware.

Tested with ESP-IDF v5.5.1 (mbedTLS 3.6.4) and on Linux with mbedTLS 3.6.2.

| Path | What |
|---|---|
| components/lwhs/ | the protocol, portable C (ESP32 + Linux) |
| apps/node/ | one firmware: role client/server x mode plain/ours/tls_cert/tls_psk/vectest |
| tests/ | vector test + Linux client/server for desktop testing |
| python/lwhs_ref.py | reference implementation and test vectors |
| python/attacks/ | MITM proxy and direct attacks |
| python/serial_log.py, analyze.py | capture CSV from the board, make tables and plots |
| docs/ | spec, daily log, threat model |

Quick start
```
cd apps/node
cp cfg/wifi.cfg.example cfg/wifi.cfg      # put your SSID, password, server IP
./build.sh server ours                    # Windows: .\build.ps1 server ours
idf.py -B build/server_ours -p PORT_S flash monitor
./build.sh client ours
idf.py -B build/client_ours -p PORT_C flash monitor
```
Test-only certificates and keys are in apps/node/main/certs (regenerate with gen_certs.sh).
