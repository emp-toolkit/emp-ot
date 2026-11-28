/* Internal header: one FrodoKEM parameter set's FrodoPKE operations for the
 * BMMFrodo base OT (declared in frodo.h). Each level file (frodo640.c,
 * frodo976.c, frodo1344.c) sets EMP_FRODO_LEVEL and includes this file once.
 *
 * The parameters and the noise table are FrodoKEM's, copied from its
 * frodo640.c / frodo976.c / frodo1344.c. The vendored noise.c and
 * frodo_macrify.c are then compiled for this level, as those files compile
 * them. KeyGen, Enc and Dec below are the FrodoPKE steps of FrodoKEM's
 * crypto_kem_keypair, crypto_kem_enc and crypto_kem_dec (kem.c), on the same
 * vendored functions and in the same order, with their seeds passed in. The
 * Fujisaki-Okamoto layer of the KEM (the hashes of pk and mu, the salt, the
 * re-encryption check) is not part of FrodoPKE and is not used.
 *
 * Those parts are adapted from PQCrypto-LWEKE, Copyright (c) Microsoft
 * Corporation, under the MIT license in third_party/frodokem/LICENSE.
 *
 * The large arrays of each call live in a heap workspace (at level 1344 they
 * come to over 100 KB, more than some threads' stacks); only the vendored
 * matrix kernels keep theirs, up to 8n entries, on the stack. */

#include "emp-ot/base_ot/frodo/frodo_config.h"
#include "emp-ot/base_ot/frodo/frodo_namespace.h"
#include "emp-ot/base_ot/frodo/frodo.h"

#include <stdlib.h>
#include <string.h>
#include "FrodoKEM/src/frodo_macrify.h"

#if EMP_FRODO_LEVEL == 640
  #define PARAMS_N 640
  #define PARAMS_LOGQ 15
  #define PARAMS_EXTRACTED_BITS 2
  #define CRYPTO_BYTES 16
  #define EMP_FRODO_SHAKE shake128
  static const uint16_t CDF_TABLE[13] = {4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767};
  static const uint16_t CDF_TABLE_LEN = 13;
#elif EMP_FRODO_LEVEL == 976
  #define PARAMS_N 976
  #define PARAMS_LOGQ 16
  #define PARAMS_EXTRACTED_BITS 3
  #define CRYPTO_BYTES 24
  #define EMP_FRODO_SHAKE shake256
  static const uint16_t CDF_TABLE[11] = {5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767};
  static const uint16_t CDF_TABLE_LEN = 11;
#elif EMP_FRODO_LEVEL == 1344
  #define PARAMS_N 1344
  #define PARAMS_LOGQ 16
  #define PARAMS_EXTRACTED_BITS 4
  #define CRYPTO_BYTES 32
  #define EMP_FRODO_SHAKE shake256
  static const uint16_t CDF_TABLE[7] = {9142, 23462, 30338, 32361, 32725, 32765, 32767};
  static const uint16_t CDF_TABLE_LEN = 7;
#else
  #error "EMP_FRODO_LEVEL must be 640, 976 or 1344"
#endif

#define PARAMS_NBAR 8
#define PARAMS_Q (1 << PARAMS_LOGQ)
#define PARAMS_STRIPE_STEP 8
#define PARAMS_PARALLEL 4
#define BYTES_SEED_A 16
#define BYTES_MU (PARAMS_EXTRACTED_BITS*PARAMS_NBAR*PARAMS_NBAR)/8
#define BYTES_SEED_SE (2*CRYPTO_BYTES)

#include "FrodoKEM/src/noise.c"
#include "FrodoKEM/src/frodo_macrify.c"

#define EMP_FRODO_API_(level, name) emp_frodo##level##_##name
#define EMP_FRODO_API(level, name)  EMP_FRODO_API_(level, name)
#define EMP_FRODO_SIZE_(level, name) EMP_FRODO##level##_##name
#define EMP_FRODO_SIZE(level, name)  EMP_FRODO_SIZE_(level, name)

#define EMP_FRODO_B_BYTES  ((PARAMS_LOGQ*PARAMS_N*PARAMS_NBAR)/8)       /* Pack(B), Pack(C1) */
#define EMP_FRODO_C2_BYTES ((PARAMS_LOGQ*PARAMS_NBAR*PARAMS_NBAR)/8)    /* Pack(C2) */
#define EMP_FRODO_HHAT_BYTES (BYTES_SEED_A + 2*PARAMS_N*PARAMS_NBAR)    /* SHAKE output Hhat reads */

_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, PKBYTES) == BYTES_SEED_A + EMP_FRODO_B_BYTES,
               "frodo.h: public-key size");
_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, SKBYTES) == 2*PARAMS_N*PARAMS_NBAR,
               "frodo.h: secret-key size");
_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, CTBYTES) == EMP_FRODO_B_BYTES + EMP_FRODO_C2_BYTES,
               "frodo.h: ciphertext size");
_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, MSGBYTES) == BYTES_MU,
               "frodo.h: plaintext size");
_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, KEYGEN_COINBYTES) == BYTES_SEED_A + BYTES_SEED_SE,
               "frodo.h: KeyGen coin size");
_Static_assert(EMP_FRODO_SIZE(EMP_FRODO_LEVEL, ENC_COINBYTES) == BYTES_SEED_SE,
               "frodo.h: Enc coin size");

/* The AVX2 frodo_mul_add_sa_plus_e works on 16 columns at a time, with
 * 32-byte-aligned loads and stores on E'. E' starts n*8 entries into
 * S' || E' || E'', which enc_ws below aligns to 32 bytes. */
_Static_assert(PARAMS_N % 16 == 0, "the AVX2 kernel needs n to be a multiple of 16");
_Static_assert((PARAMS_N*PARAMS_NBAR*sizeof(uint16_t)) % 32 == 0,
               "E' must start 32-byte aligned inside S' || E' || E''");

/* The workspaces. Each is allocated 32-byte aligned, so every member is. */
struct keygen_ws {                                                  /* keygen, bmm_receiver_key */
    ALIGN_HEADER(32) uint16_t SE[2*PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);  /* S || E; secret */
    ALIGN_HEADER(32) uint16_t B[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
    ALIGN_HEADER(32) uint16_t H[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);    /* Hhat's B part */
    uint8_t hhat[EMP_FRODO_HHAT_BYTES];
};
struct sender_ws {                                                  /* bmm_sender_keys */
    ALIGN_HEADER(32) uint16_t R[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
    ALIGN_HEADER(32) uint16_t H[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
    uint8_t hhat[EMP_FRODO_HHAT_BYTES];
};
struct enc_ws {                                                     /* encrypt */
    ALIGN_HEADER(32) uint16_t Sp[(2*PARAMS_N+PARAMS_NBAR)*PARAMS_NBAR] ALIGN_FOOTER(32);  /* S' || E' || E''; secret */
    ALIGN_HEADER(32) uint16_t Bp[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
    ALIGN_HEADER(32) uint16_t B[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
};
struct dec_ws {                                                     /* decrypt */
    ALIGN_HEADER(32) uint16_t S[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);    /* secret */
    ALIGN_HEADER(32) uint16_t Bp[PARAMS_N*PARAMS_NBAR] ALIGN_FOOTER(32);
};

/* FrodoPKE.KeyGen's arithmetic (kem.c, crypto_kem_keypair): S and E from
 * SHAKE(0x5F || seed_SE), B = A*S + E with A expanded from seed_A. Leaves
 * S || E in ws->SE and B, unreduced, in ws->B. */
static void keygen_core(struct keygen_ws *ws, const uint8_t *seed_A,
                        const uint8_t *seed_SE) {
    uint16_t *S = ws->SE;                                              // contains secret data
    uint16_t *E = &ws->SE[PARAMS_N*PARAMS_NBAR];                       // contains secret data
    uint8_t shake_input_seedSE[1 + BYTES_SEED_SE];                     // contains secret data

    shake_input_seedSE[0] = 0x5F;
    memcpy(&shake_input_seedSE[1], seed_SE, BYTES_SEED_SE);
    EMP_FRODO_SHAKE((uint8_t*)S, 2*PARAMS_N*PARAMS_NBAR*sizeof(uint16_t), shake_input_seedSE, 1 + BYTES_SEED_SE);
    for (size_t i = 0; i < 2 * PARAMS_N * PARAMS_NBAR; i++) {
        S[i] = LE_TO_UINT16(S[i]);
    }
    frodo_sample_n(S, PARAMS_N*PARAMS_NBAR);
    frodo_sample_n(E, PARAMS_N*PARAMS_NBAR);
    frodo_mul_add_as_plus_e(ws->B, S, E, seed_A);

    clear_bytes(shake_input_seedSE, 1 + BYTES_SEED_SE);
}

/* The secret key is S^T as little-endian uint16, FrodoKEM's sk_S. Converts S
 * in place. */
static void store_sk(uint8_t *sk, uint16_t *S) {
    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {
        S[i] = UINT16_TO_LE(S[i]);
    }
    memcpy(sk, S, 2*PARAMS_N*PARAMS_NBAR);
}

/* Hhat(h_in), the element of G read from SHAKE(h_in) (frodo.h): the seed
 * part into h_seedA, the Z_q^{n x 8} part into H. buf holds the SHAKE output. */
static void hhat(uint8_t *h_seedA, uint16_t *H, uint8_t *buf,
                 const uint8_t *h_in, size_t h_inlen) {
    EMP_FRODO_SHAKE(buf, EMP_FRODO_HHAT_BYTES, h_in, h_inlen);
    memcpy(h_seedA, buf, BYTES_SEED_A);
    const uint8_t *w = buf + BYTES_SEED_A;
    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {
        H[i] = (uint16_t)((w[2*i] | (w[2*i + 1] << 8)) & (PARAMS_Q - 1));
    }
}

int EMP_FRODO_API(EMP_FRODO_LEVEL, keygen)(uint8_t *pk, uint8_t *sk, const uint8_t *coins) {
    const uint8_t *seed_A = coins;
    const uint8_t *seed_SE = coins + BYTES_SEED_A;
    struct keygen_ws *ws = aligned_alloc(32, sizeof *ws);
    if (ws == NULL) return -1;

    keygen_core(ws, seed_A, seed_SE);
    memcpy(pk, seed_A, BYTES_SEED_A);
    frodo_pack(pk + BYTES_SEED_A, EMP_FRODO_B_BYTES, ws->B, PARAMS_N*PARAMS_NBAR, PARAMS_LOGQ);
    store_sk(sk, ws->SE);

    clear_bytes((uint8_t *)ws->SE, sizeof ws->SE);
    free(ws);
    return 0;
}

int EMP_FRODO_API(EMP_FRODO_LEVEL, bmm_receiver_key)(uint8_t *r, uint8_t *sk,
                                                     const uint8_t *coins,
                                                     const uint8_t *h_in,
                                                     size_t h_inlen) {
    const uint8_t *seed_A = coins;
    const uint8_t *seed_SE = coins + BYTES_SEED_A;
    uint8_t h_seedA[BYTES_SEED_A];
    struct keygen_ws *ws = aligned_alloc(32, sizeof *ws);
    if (ws == NULL) return -1;

    keygen_core(ws, seed_A, seed_SE);
    hhat(h_seedA, ws->H, ws->hhat, h_in, h_inlen);

    // r = pk - Hhat(h_in): XOR on the seed part, subtraction mod q on B.
    for (int i = 0; i < BYTES_SEED_A; i++) {
        r[i] = seed_A[i] ^ h_seedA[i];
    }
    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {
        ws->B[i] = (uint16_t)((ws->B[i] - ws->H[i]) & (PARAMS_Q - 1));
    }
    frodo_pack(r + BYTES_SEED_A, EMP_FRODO_B_BYTES, ws->B, PARAMS_N*PARAMS_NBAR, PARAMS_LOGQ);
    store_sk(sk, ws->SE);

    clear_bytes((uint8_t *)ws->SE, sizeof ws->SE);
    free(ws);
    return 0;
}

int EMP_FRODO_API(EMP_FRODO_LEVEL, bmm_sender_keys)(uint8_t *pk0, uint8_t *pk1,
                                                    const uint8_t *r,
                                                    const uint8_t *h_in0,
                                                    const uint8_t *h_in1,
                                                    size_t h_inlen) {
    uint8_t h_seedA[BYTES_SEED_A];
    uint8_t *pk[2] = {pk0, pk1};
    const uint8_t *h_in[2] = {h_in0, h_in1};
    struct sender_ws *ws = aligned_alloc(32, sizeof *ws);
    if (ws == NULL) return -1;

    frodo_unpack(ws->R, PARAMS_N*PARAMS_NBAR, r + BYTES_SEED_A, EMP_FRODO_B_BYTES, PARAMS_LOGQ);
    for (int beta = 0; beta < 2; beta++) {
        // pk_beta = r + Hhat(h_in_beta): XOR on the seed part, addition mod q on B.
        hhat(h_seedA, ws->H, ws->hhat, h_in[beta], h_inlen);
        for (int i = 0; i < BYTES_SEED_A; i++) {
            pk[beta][i] = r[i] ^ h_seedA[i];
        }
        for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {
            ws->H[i] = (uint16_t)((ws->R[i] + ws->H[i]) & (PARAMS_Q - 1));
        }
        frodo_pack(pk[beta] + BYTES_SEED_A, EMP_FRODO_B_BYTES, ws->H, PARAMS_N*PARAMS_NBAR, PARAMS_LOGQ);
    }

    free(ws);
    return 0;
}

int EMP_FRODO_API(EMP_FRODO_LEVEL, encrypt)(uint8_t *ct, const uint8_t *m,
                                            const uint8_t *pk, const uint8_t *coins) {
    const uint8_t *pk_seedA = &pk[0];
    const uint8_t *pk_b = &pk[BYTES_SEED_A];
    uint8_t *ct_c1 = &ct[0];
    uint8_t *ct_c2 = &ct[EMP_FRODO_B_BYTES];
    uint16_t V[PARAMS_NBAR*PARAMS_NBAR] = {0};                         // contains secret data
    uint16_t C[PARAMS_NBAR*PARAMS_NBAR] = {0};
    uint16_t mu[BYTES_MU/2];                                           // contains secret data
    uint8_t shake_input_seedSE[1 + BYTES_SEED_SE];                     // contains secret data
    struct enc_ws *ws = aligned_alloc(32, sizeof *ws);
    if (ws == NULL) return -1;
    uint16_t *Sp = ws->Sp;                                             // contains secret data
    uint16_t *Ep = &ws->Sp[PARAMS_N*PARAMS_NBAR];                      // contains secret data
    uint16_t *Epp = &ws->Sp[2*PARAMS_N*PARAMS_NBAR];                   // contains secret data

    memcpy(mu, m, BYTES_MU);

    // Generate Sp and Ep, and compute Bp = Sp*A + Ep. Generate A on-the-fly
    shake_input_seedSE[0] = 0x96;
    memcpy(&shake_input_seedSE[1], coins, BYTES_SEED_SE);
    EMP_FRODO_SHAKE((uint8_t*)Sp, (2*PARAMS_N+PARAMS_NBAR)*PARAMS_NBAR*sizeof(uint16_t), shake_input_seedSE, 1 + BYTES_SEED_SE);
    for (size_t i = 0; i < (2 * PARAMS_N + PARAMS_NBAR) * PARAMS_NBAR; i++) {
        Sp[i] = LE_TO_UINT16(Sp[i]);
    }
    frodo_sample_n(Sp, PARAMS_N*PARAMS_NBAR);
    frodo_sample_n(Ep, PARAMS_N*PARAMS_NBAR);
    frodo_mul_add_sa_plus_e(ws->Bp, Sp, Ep, pk_seedA);
    frodo_pack(ct_c1, EMP_FRODO_B_BYTES, ws->Bp, PARAMS_N*PARAMS_NBAR, PARAMS_LOGQ);

    // Generate Epp, and compute V = Sp*B + Epp
    frodo_sample_n(Epp, PARAMS_NBAR*PARAMS_NBAR);
    frodo_unpack(ws->B, PARAMS_N*PARAMS_NBAR, pk_b, EMP_FRODO_B_BYTES, PARAMS_LOGQ);
    frodo_mul_add_sb_plus_e(V, ws->B, Sp, Epp);

    // Encode mu, and compute C = V + enc(mu) (mod q)
    frodo_key_encode(C, mu);
    frodo_add(C, V, C);
    frodo_pack(ct_c2, EMP_FRODO_C2_BYTES, C, PARAMS_NBAR*PARAMS_NBAR, PARAMS_LOGQ);

    clear_bytes((uint8_t *)V, PARAMS_NBAR*PARAMS_NBAR*sizeof(uint16_t));
    clear_bytes((uint8_t *)ws->Sp, sizeof ws->Sp);
    clear_bytes((uint8_t *)mu, BYTES_MU);
    clear_bytes(shake_input_seedSE, 1 + BYTES_SEED_SE);
    free(ws);
    return 0;
}

int EMP_FRODO_API(EMP_FRODO_LEVEL, decrypt)(uint8_t *m, const uint8_t *ct, const uint8_t *sk) {
    uint16_t W[PARAMS_NBAR*PARAMS_NBAR] = {0};                         // contains secret data
    uint16_t C[PARAMS_NBAR*PARAMS_NBAR] = {0};
    uint16_t muprime[BYTES_MU/2];                                      // contains secret data
    const uint8_t *ct_c1 = &ct[0];
    const uint8_t *ct_c2 = &ct[EMP_FRODO_B_BYTES];
    struct dec_ws *ws = aligned_alloc(32, sizeof *ws);
    if (ws == NULL) return -1;
    uint16_t *S = ws->S;                                               // contains secret data

    memcpy(S, sk, 2*PARAMS_N*PARAMS_NBAR);
    for (size_t i = 0; i < PARAMS_N * PARAMS_NBAR; i++) {
        S[i] = LE_TO_UINT16(S[i]);
    }

    // Compute W = C - Bp*S (mod q), and decode the randomness mu
    frodo_unpack(ws->Bp, PARAMS_N*PARAMS_NBAR, ct_c1, EMP_FRODO_B_BYTES, PARAMS_LOGQ);
    frodo_unpack(C, PARAMS_NBAR*PARAMS_NBAR, ct_c2, EMP_FRODO_C2_BYTES, PARAMS_LOGQ);
    frodo_mul_bs(W, ws->Bp, S);
    frodo_sub(W, C, W);
    frodo_key_decode(muprime, W);
    memcpy(m, muprime, BYTES_MU);

    clear_bytes((uint8_t *)W, PARAMS_NBAR*PARAMS_NBAR*sizeof(uint16_t));
    clear_bytes((uint8_t *)ws->S, sizeof ws->S);
    clear_bytes((uint8_t *)muprime, BYTES_MU);
    free(ws);
    return 0;
}
