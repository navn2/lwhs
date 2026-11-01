# LWHS protocol spec v1 (frozen on day 1 - do not change after)

## Crypto
X25519 ECDH, HKDF-SHA256, HMAC-SHA256 truncated to 16 bytes, AES-128-GCM.

## Framing
Every message on TCP: `length (2 bytes, big-endian) | payload`.
Before the handshake the client may send any number of 1-byte `'P'` pings
(the server echoes each), then one `'H'` byte to start.

## Messages
| Message | Bytes | Layout |
|---|---|---|
| ClientHello | 54 | 0x01 · version 0x01 · client ID (4, BE) · nonce (16) · X25519 pub (32) |
| ServerHello | 69 | 0x02 · server ID (4, BE) · nonce (16) · X25519 pub (32) · MAC_s (16) |
| ClientFinished | 17 | 0x03 · MAC_c (16) |

## Key schedule
```
ss    = X25519(my_priv, peer_pub)              reject if all zero
TH1   = SHA-256(CH || SH[0:53])                 SH without its MAC
TH2   = SHA-256(CH || SH)                       full SH
PRK   = HKDF-Extract(salt = PSK, ikm = ss)
k_sf  = HKDF-Expand(PRK, "lwhs s fin" || TH1, 32)
k_cf  = HKDF-Expand(PRK, "lwhs c fin" || TH1, 32)
MAC_s = HMAC-SHA256(k_sf, TH1)[0:16]
MAC_c = HMAC-SHA256(k_cf, TH2)[0:16]
k_c2s || iv_c2s = HKDF-Expand(PRK, "lwhs c2s" || TH2, 28)   16-byte key, 12-byte IV
k_s2c || iv_s2c = HKDF-Expand(PRK, "lwhs s2c" || TH2, 28)
```
Ephemeral private keys, ss, PRK and Finished keys are wiped after the handshake.

## Records
`seq (8, BE) | length (2, BE) | ciphertext | tag (16)`
nonce = iv XOR (0x00000000 || seq), AAD = seq || length.
Receiver accepts only seq == expected; first record is seq 0 in each direction.

## Failure
Any wrong type, version, length, unknown ID, bad MAC or bad tag: close the socket, send nothing.

## Provisioning (demo values)
Client ID 0x00000001, server ID 0x00000100, PSK = bytes 0x40..0x5f.
