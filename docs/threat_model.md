# Threat model (fill in during days 22-23)

## 1. System and assets
- Two pre-provisioned ESP32 nodes, closed Wi-Fi network.
- Assets: application data, session keys, each device's PSK.

## 2. Attacker model
Dolev-Yao network attacker: can read, drop, modify, replay and inject any packet.
Cannot break X25519, SHA-256, HMAC or AES-GCM. Cannot read device flash (see 5).

## 3. Security goals and how the design meets them
| Goal | Mechanism | Evidence (test) |
|---|---|---|
| Mutual authentication | Finished MACs keyed from PSK + ECDH | swapkeys, flip-sh, wrong-psk |
| Confidentiality | AES-128-GCM with HKDF-derived keys | Wireshark capture |
| Integrity | GCM tag; header in AAD | flip-record |
| Replay protection | sequence numbers; fresh nonces + ephemeral keys per handshake | replay, replay-hello |
| Forward secrecy | ephemeral X25519, keys wiped after handshake | design argument |
| Robustness | strict length checks, 5 s socket timeout | fuzz (N inputs) |

## 4. Out of scope (stated limits)
- PSK extraction from a captured device -> mitigation: flash encryption + secure boot
- No revocation / no PKI-style scaling: new devices are provisioned by hand
- Key-compromise impersonation: whoever holds a link's PSK can play either side
- Denial of service, traffic analysis (sizes, timing)
- Identity privacy: client ID is sent in clear

## 5. Comparison with TLS
| Property | tls_cert | tls_psk | ours |
|---|---|---|---|
| Mutual auth | certificates | PSK | PSK |
| Forward secrecy | yes (ECDHE) | yes (ECDHE) | yes |
| Revocation | yes (CRL/OCSP possible) | no | no |
| Identity hiding | no in 1.2 | no | no |
| Standardised / audited | yes | yes | no - student design |
