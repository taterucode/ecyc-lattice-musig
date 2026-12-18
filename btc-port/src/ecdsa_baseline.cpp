// Baseline: secp256k1 ECDSA verification via OpenSSL libcrypto (this is
// NOT Bitcoin Core's libsecp256k1; it establishes the order of magnitude
// on this machine for the ECyc-SIS comparison). ECDSA verify over a
// DER-encoded signature, as legacy Bitcoin inputs carry.
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>

int main() {
    EC_KEY* key = EC_KEY_new_by_curve_name(NID_secp256k1);
    EC_KEY_generate_key(key);
    unsigned char msg[32];
    for (int i = 0; i < 32; i++) msg[i] = (unsigned char)(i * 7 + 3);

    // sign + get DER sig
    ECDSA_SIG* sig = ECDSA_do_sign(msg, 32, key);
    int derlen = i2d_ECDSA_SIG(sig, nullptr);
    std::vector<unsigned char> der(derlen);
    unsigned char* p = der.data();
    i2d_ECDSA_SIG(sig, &p);

    int ok = ECDSA_do_verify(msg, 32, sig, key);
    printf("openssl secp256k1 ECDSA self-check: %s (DER sig %d bytes)\n",
           ok == 1 ? "PASS" : "FAIL", derlen);

    const int N = 5000;
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < N; i++) {
        ECDSA_SIG* s = d2i_ECDSA_SIG(nullptr, (const unsigned char**)&p,
                                      derlen);
        p = der.data();
        volatile int r = ECDSA_do_verify(msg, 32, s, key);
        (void)r;
        ECDSA_SIG_free(s);
    }
    auto t1 = std::chrono::steady_clock::now();
    double us = std::chrono::duration<double, std::micro>(t1 - t0).count() / N;
    printf("bench: %d verifies, %.1f us/verify (incl. DER decode)\n", N, us);
    ECDSA_SIG_free(sig);
    EC_KEY_free(key);
    return 0;
}
