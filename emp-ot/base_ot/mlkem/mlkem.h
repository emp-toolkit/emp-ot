#ifndef EMP_OT_MLKEM_H__
#define EMP_OT_MLKEM_H__

/* Internal header: the ML-KEM operations the BMM base OT runs, at each of
 * FIPS 203's three parameter sets, on the vendored mlkem-native
 * (mlkem_level.h), and the K-PKE that AESOPOT4 runs at the same three levels
 * (aesop_ot_kpke.h). Included only by bmm.cpp, aesop_ot4.cpp, the level files
 * and the tests.
 *
 * Polynomial vectors cross this interface in FIPS 203's ByteEncode12 encoding
 * of the NTT domain, the encoding of an ML-KEM public key's t̂. That encoding
 * is the same on every mlkem-native backend. */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EMP_MLKEM_SYMBYTES 32  /* seeds and coins */
#define EMP_MLKEM_MSGBYTES 32  /* K-PKE plaintext */

/* Per level: an element of R_q^K in the NTT domain, the K-PKE public key
 * (t̂, rho), the K-PKE secret key ŝ, and the K-PKE ciphertext (u, v). */
#define EMP_MLKEM512_POLYVECBYTES 768
#define EMP_MLKEM512_PKBYTES 800
#define EMP_MLKEM512_SKBYTES 768
#define EMP_MLKEM512_CTBYTES 768
#define EMP_MLKEM768_POLYVECBYTES 1152
#define EMP_MLKEM768_PKBYTES 1184
#define EMP_MLKEM768_SKBYTES 1152
#define EMP_MLKEM768_CTBYTES 1088
#define EMP_MLKEM1024_POLYVECBYTES 1536
#define EMP_MLKEM1024_PKBYTES 1568
#define EMP_MLKEM1024_SKBYTES 1536
#define EMP_MLKEM1024_CTBYTES 1568

/* SHAKE-256 from the vendored FIPS 202 code. */
void emp_mlkem_shake256(uint8_t *out, size_t outlen, const uint8_t *in,
                        size_t inlen);

/* SHAKE-256 to outlen bytes and SHA3-256 on the same Keccak, native where the
 * build has a backend: of one input, or of four inputs of one length at once
 * (the 4-way permutation). The inputs may be secret; the states are wiped. */
void emp_mlkem_shake256x4(uint8_t *out0, uint8_t *out1, uint8_t *out2,
                          uint8_t *out3, size_t outlen, const uint8_t *in0,
                          const uint8_t *in1, const uint8_t *in2,
                          const uint8_t *in3, size_t inlen);
void emp_mlkem_sha3_256(uint8_t out[32], const uint8_t *in, size_t inlen);
void emp_mlkem_sha3_256x4(uint8_t out0[32], uint8_t out1[32],
                          uint8_t out2[32], uint8_t out3[32],
                          const uint8_t *in0, const uint8_t *in1,
                          const uint8_t *in2, const uint8_t *in3,
                          size_t inlen);

/* For each level N in {512, 768, 1024}, with the sizes above:
 *
 * emp_mlkemN_bmm_receiver_key(r, sk, rho, noise, h_seed)
 *   The receiver's first message for one OT, with choice b. K-PKE.KeyGen
 *   under the matrix seed rho and the noise coins `noise`, with rho given
 *   instead of derived from the coins, gives (t̂, ŝ). Then
 *   r = t̂ − Ĥ(h_seed), where Ĥ(seed)[j] = SampleNTT(seed || j || 0).
 *   Writes r and the secret key ŝ.
 *
 * emp_mlkemN_bmm_sender_keys(ek0, ek1, r, rho, h_seed0, h_seed1)
 *   The sender's two public keys for one OT: ek_β = (r + Ĥ(h_seed_β), rho).
 *   Returns 0, or -1 if (r, rho) fails FIPS 203's modulus check, i.e. r is
 *   not the canonical encoding of an element of R_q^K.
 *
 * emp_mlkemN_encrypt(ct, m, ek, coins), emp_mlkemN_decrypt(m, ct, sk)
 *   K-PKE.Encrypt and K-PKE.Decrypt, mlkem-native's unchanged. Return 0. */
#define EMP_MLKEM_DECLARE_LEVEL(N)                                           \
  void emp_mlkem##N##_bmm_receiver_key(uint8_t *r, uint8_t *sk,              \
                                       const uint8_t *rho,                   \
                                       const uint8_t *noise,                 \
                                       const uint8_t *h_seed);               \
  int emp_mlkem##N##_bmm_sender_keys(uint8_t *ek0, uint8_t *ek1,             \
                                     const uint8_t *r, const uint8_t *rho,   \
                                     const uint8_t *h_seed0,                 \
                                     const uint8_t *h_seed1);                \
  int emp_mlkem##N##_encrypt(uint8_t *ct, const uint8_t *m,                  \
                             const uint8_t *ek, const uint8_t *coins);       \
  int emp_mlkem##N##_decrypt(uint8_t *m, const uint8_t *ct, const uint8_t *sk);

EMP_MLKEM_DECLARE_LEVEL(512)
EMP_MLKEM_DECLARE_LEVEL(768)
EMP_MLKEM_DECLARE_LEVEL(1024)

#undef EMP_MLKEM_DECLARE_LEVEL

/* The K-PKE that AESOPOT4 runs (aesop_ot_kpke.h): FIPS 203's K-PKE at each
 * level's ring, module rank K and noise, with two changes. KeyGen takes the
 * matrix seed rho and the noise seed as inputs, in place of expanding one seed
 * with G. The ciphertext compresses u to d_u = 9 and v to d_v = 3 bits per
 * coefficient at every level (FIPS 203: (10, 4) at 512 and 768, (11, 5) at
 * 1024). Vectors of R_q^K are EMP_MLKEM<N>_POLYVECBYTES = 384 K bytes of
 * ByteEncode12 of the NTT domain. A ciphertext is ByteEncode9 of each of u's K
 * compressed polynomials, then ByteEncode3 of compressed v: 32 (9 K + 3)
 * bytes. */
#define EMP_MLKEM_AESOP_OT_DU 9
#define EMP_MLKEM_AESOP_OT_DV 3
#define EMP_MLKEM512_AESOP_OT_CTBYTES 672
#define EMP_MLKEM768_AESOP_OT_CTBYTES 960
#define EMP_MLKEM1024_AESOP_OT_CTBYTES 1248

/* The ciphertext codec, the same at every level (compiled with the
 * level-independent code), exposed for its tests. Compress_d then
 * ByteEncode_d of one polynomial (256 coefficients in [-q, q)) into 32 d
 * bytes, and the inverse ByteDecode_d then Decompress_d, for d in {3, 9}. */
void emp_mlkem_aesop_ot_compress_poly(uint8_t *out, const int16_t in[256],
                                      unsigned d);
void emp_mlkem_aesop_ot_decompress_poly(int16_t out[256], const uint8_t *in,
                                        unsigned d);
uint16_t emp_mlkem_aesop_ot_compress_coefficient(int16_t x, unsigned d);
int16_t emp_mlkem_aesop_ot_decompress_coefficient(uint16_t y, unsigned d);

/* KeyGen reads each matrix entry's SHAKE128 stream to exactly this many
 * blocks, and emp_mlkem_aesop_ot_sample_ntt parses them (exposed for its
 * tests): the first 256 of the 12-bit candidates below q into r, every
 * candidate parsed without a branch on its value. Returns 1 if there were 256,
 * else 0. */
#define EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS 4
#define EMP_MLKEM_AESOP_OT_MATRIX_BYTES (EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS * 168)

/* A status return that the caller must check. */
#if defined(__GNUC__) || defined(__clang__)
#define EMP_MLKEM_MUST_CHECK __attribute__((warn_unused_result))
#else
#define EMP_MLKEM_MUST_CHECK
#endif

EMP_MLKEM_MUST_CHECK int emp_mlkem_aesop_ot_sample_ntt(int16_t r[256],
                                                       const uint8_t *buf);

/* For each level N in {512, 768, 1024}, with the sizes above:
 *
 * emp_mlkemN_aesop_ot_keygen(t_hat, s_hat, rho, noise)
 *   K-PKE.KeyGen under the matrix seed rho and the noise seed `noise`:
 *   t̂ = Â ŝ + ê, with Â[i][j] = SampleNTT(rho || j || i). Writes t̂ and ŝ and
 *   returns 0, or returns -1 (writing nothing) if an entry's
 *   EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS blocks held fewer than 256 coefficients
 *   (probability 2^-105.15 per entry).
 *
 * emp_mlkemN_aesop_ot_encrypt(ct, rho, t_hat, m, coins)
 *   K-PKE.Encrypt of m under the public key (t̂, rho) with the coins `coins`.
 *   Returns 0, or -1 (writing nothing) if t̂ is not a canonical encoding,
 *   i.e. some coefficient is not below q.
 *
 * emp_mlkemN_aesop_ot_decrypt(m, ct, s_hat)
 *   K-PKE.Decrypt. Every ciphertext string decodes to a message. Returns 0,
 *   or -1 (writing nothing) if ŝ is not a canonical encoding.
 *
 * emp_mlkemN_aesop_ot_canonical(bytes)
 *   Whether `bytes` (384 K of them) is a canonical ByteEncode12, every
 *   coefficient below q. */
#define EMP_MLKEM_DECLARE_AESOP_OT_LEVEL(N)                                  \
  EMP_MLKEM_MUST_CHECK int emp_mlkem##N##_aesop_ot_keygen(                  \
      uint8_t *t_hat, uint8_t *s_hat, const uint8_t *rho,                    \
      const uint8_t *noise);                                                 \
  EMP_MLKEM_MUST_CHECK int emp_mlkem##N##_aesop_ot_encrypt(                 \
      uint8_t *ct, const uint8_t *rho, const uint8_t *t_hat, const uint8_t *m, \
      const uint8_t *coins);                                                 \
  EMP_MLKEM_MUST_CHECK int emp_mlkem##N##_aesop_ot_decrypt(                 \
      uint8_t *m, const uint8_t *ct, const uint8_t *s_hat);                  \
  EMP_MLKEM_MUST_CHECK int emp_mlkem##N##_aesop_ot_canonical(               \
      const uint8_t *bytes);

EMP_MLKEM_DECLARE_AESOP_OT_LEVEL(512)
EMP_MLKEM_DECLARE_AESOP_OT_LEVEL(768)
EMP_MLKEM_DECLARE_AESOP_OT_LEVEL(1024)

#undef EMP_MLKEM_DECLARE_AESOP_OT_LEVEL

#ifdef __cplusplus
}
#endif

#endif /* EMP_OT_MLKEM_H__ */
