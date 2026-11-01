/*
 * test_vectors.c - checks lwhs_crypto.c against python/lwhs_ref.py.
 * Runs on Linux (make test) and on the ESP32 (apps/vectest).
 * Prints PASS/FAIL per value and returns the number of failures.
 */
#include <stdio.h>
#include <string.h>
#include "lwhs.h"

/* Copied from `python3 lwhs_ref.py vectors` */
#define V_CLIENT_PRIV "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
#define V_SERVER_PRIV "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
#define V_PSK         "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
#define V_CLIENT_PUB  "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
#define V_SERVER_PUB  "5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b"
#define V_SS          "a84dc7c3c8f058b1b2dc4cd1e9b5dc0a7987f88b6a9564cde3391fc421159e77"
#define V_CH          "010100000001a0a1a2a3a4a5a6a7a8a9aaabacadaeaf07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
#define V_SH          "0200000100b0b1b2b3b4b5b6b7b8b9babbbcbdbebf5869aff450549732cbaaed5e5df9b30a6da31cb0e5742bad5ad4a1a768f1a67b55d01e85b4b95042f0f6ac4ec6ad7177"
#define V_TH1         "2db2fa16ccb9cb8f935e7e66e013bec940b2a77a7b3e6d84158c87e59cf3ae03"
#define V_TH2         "d616a437e91b08c2184baa4ea3c6f5a4719f76fd81382965e99fb9856140ff2d"
#define V_PRK         "23ad23060512972ff147b7d00860f2ae2e6fe0c05522ed250a1f284821145c47"
#define V_MAC_S       "55d01e85b4b95042f0f6ac4ec6ad7177"
#define V_MAC_C       "152e8678145c3282f71f0aa1d17335b2"
#define V_K_C2S       "03e0454f602912875137a57d57690d03"
#define V_IV_C2S      "180177eefb1fbca78add9471"
#define V_K_S2C       "0490dfbd5d3a6c51e8ff0133374d9d9a"
#define V_IV_S2C      "d43b38c8c2d6c0b5be75295a"

static size_t unhex(const char *h, uint8_t *out)
{
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) sscanf(h + 2 * i, "%2hhx", &out[i]);
    return n;
}

static int check(const char *name, const uint8_t *got, const char *want_hex)
{
    uint8_t want[128];
    size_t n = unhex(want_hex, want);
    int ok = memcmp(got, want, n) == 0;
    printf("%-10s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) {
        printf("   got  ");
        for (size_t i = 0; i < n; i++) printf("%02x", got[i]);
        printf("\n   want %s\n", want_hex);
    }
    return ok ? 0 : 1;
}

int lwhs_run_vector_tests(void)
{
    uint8_t cpriv[32], spriv[32], psk[32], ch[LWHS_CH_LEN], sh[LWHS_SH_LEN];
    uint8_t pub[32], ss[32], ss2[32];
    lwhs_keys_t k;
    int fails = 0;

    unhex(V_CLIENT_PRIV, cpriv);
    unhex(V_SERVER_PRIV, spriv);
    unhex(V_PSK, psk);
    unhex(V_CH, ch);
    unhex(V_SH, sh);

    lwhs_x25519_public(cpriv, pub);  fails += check("client_pub", pub, V_CLIENT_PUB);
    lwhs_x25519_public(spriv, pub);  fails += check("server_pub", pub, V_SERVER_PUB);

    unhex(V_SERVER_PUB, pub);
    lwhs_x25519_shared(cpriv, pub, ss);   fails += check("ss(c)", ss, V_SS);
    unhex(V_CLIENT_PUB, pub);
    lwhs_x25519_shared(spriv, pub, ss2);  fails += check("ss(s)", ss2, V_SS);

    lwhs_key_schedule(ss, psk, ch, sh, &k);
    fails += check("th1", k.th1, V_TH1);
    fails += check("th2", k.th2, V_TH2);
    fails += check("prk", k.prk, V_PRK);
    fails += check("mac_s", k.mac_s, V_MAC_S);
    fails += check("mac_c", k.mac_c, V_MAC_C);
    fails += check("k_c2s", k.k_c2s, V_K_C2S);
    fails += check("iv_c2s", k.iv_c2s, V_IV_C2S);
    fails += check("k_s2c", k.k_s2c, V_K_S2C);
    fails += check("iv_s2c", k.iv_s2c, V_IV_S2C);

    printf("%s: %d failure(s)\n", fails ? "VECTOR TEST FAILED" : "ALL VECTORS PASS", fails);
    return fails;
}

#ifndef ESP_PLATFORM
int main(void) { return lwhs_run_vector_tests(); }
#endif
