/*
 * The K-PKE that AESOPOT4 runs (mlkem.h), on the vendored mlkem-native at one
 * ML-KEM level. Included once by each of mlkem512.c, mlkem768.c and
 * mlkem1024.c, after mlkem_level.h, so it compiles in that level's translation
 * unit and reaches the same file-local internals as BMM's code there; it is not
 * a header for other files. The ciphertext codec is the same at every level and
 * is compiled with the level-independent code (mlkem512.c).
 *
 * KeyGen is mlk_indcpa_keypair_derand's body with rho and the noise seed given
 * instead of expanded from one seed, and with its matrix sampled from a fixed
 * number of SHAKE128 blocks (aesop_ot_gen_matrix below): the receiver's choice
 * selects rho. Encrypt and Decrypt are mlk_indcpa_enc's and mlk_indcpa_dec's
 * bodies with the ciphertext packed by the codec below (d_u = 9, d_v = 3) in
 * place of mlkem-native's. The ring arithmetic, noise and message encoding are
 * mlkem-native's for the level, on the backend the build selects; the interface
 * is ByteEncode12, the same on every backend. Each function wipes what
 * upstream's wipes.
 */
#ifndef EMP_OT_MLKEM_AESOP_OT_KPKE_H__
#define EMP_OT_MLKEM_AESOP_OT_KPKE_H__

#if !defined(EMP_OT_MLKEM_LEVEL_H__)
#error "aesop_ot_kpke.h is included by mlkem{512,768,1024}.c, after mlkem_level.h"
#endif

#if 32 * (EMP_MLKEM_AESOP_OT_DU * MLKEM_K + EMP_MLKEM_AESOP_OT_DV) != \
    EMP_MLKEM_SIZE(AESOP_OT_CTBYTES)
#error "mlkem.h's AESOPOT4 ciphertext size does not match this ML-KEM level"
#endif

/* ---- The ciphertext codec: Compress_d and ByteEncode_d, d in {3, 9}. ------
 * Coefficients are in the standard order on every backend: u and v leave the
 * inverse NTT before they are packed, and are unpacked before the NTT. Every
 * loop bound, index and shift depends only on d and the position, and the
 * division by q is a multiply and shift, so neither depends on the values. */
#if defined(MLK_CONFIG_MULTILEVEL_WITH_SHARED)

/* floor(n / q) for n < 2^21. M = ceil(2^32 / q) exceeds 2^32 / q by less than
 * 0.6, so n M / 2^32 exceeds n / q by less than 2^21 * 0.6 / 2^32 < 2^-11.73,
 * which is below 1/q = 2^-11.70, the least distance from n / q up to the next
 * integer.
 * Compress_d below passes at most (q - 1) 2^9 + (q - 1) / 2. */
static uint32_t aesop_ot_div_q(uint32_t n)
{
  return (uint32_t)(((uint64_t)n * 1290168u) >> 32);
}

uint16_t emp_mlkem_aesop_ot_compress_coefficient(int16_t x, unsigned d)
{
  /* The representative in [0, q) of x in [-q, q), without a branch. */
  uint32_t u = (uint16_t)x;
  u = (u + ((0u - (u >> 15)) & MLKEM_Q)) & 0xFFFFu;
  /* round(2^d u / q) mod 2^d; q is odd, so there are no ties. */
  return (uint16_t)(aesop_ot_div_q((u << d) + (MLKEM_Q - 1) / 2) &
                    ((1u << d) - 1u));
}

int16_t emp_mlkem_aesop_ot_decompress_coefficient(uint16_t y, unsigned d)
{
  /* round(q y / 2^d), halves upward. */
  const uint32_t v = (uint32_t)(y & ((1u << d) - 1u));
  return (int16_t)((v * MLKEM_Q + (1u << (d - 1))) >> d);
}

/* Compress_d of all 256 coefficients, d fixed by the caller so that the loop
 * vectorizes. */
static MLK_INLINE void aesop_ot_compress_coefficients(uint16_t t[MLKEM_N],
                                                      const int16_t in[MLKEM_N],
                                                      unsigned d)
{
  unsigned i;
  for (i = 0; i < MLKEM_N; i++)
  {
    t[i] = emp_mlkem_aesop_ot_compress_coefficient(in[i], d);
  }
}

/* ByteEncode_d of eight d-bit values into d bytes: value j fills bits
 * d j .. d j + d - 1, little-endian. */
static void aesop_ot_pack9(uint8_t r[9], const uint16_t c[8])
{
  r[0] = (uint8_t)c[0];
  r[1] = (uint8_t)((c[0] >> 8) | (c[1] << 1));
  r[2] = (uint8_t)((c[1] >> 7) | (c[2] << 2));
  r[3] = (uint8_t)((c[2] >> 6) | (c[3] << 3));
  r[4] = (uint8_t)((c[3] >> 5) | (c[4] << 4));
  r[5] = (uint8_t)((c[4] >> 4) | (c[5] << 5));
  r[6] = (uint8_t)((c[5] >> 3) | (c[6] << 6));
  r[7] = (uint8_t)((c[6] >> 2) | (c[7] << 7));
  r[8] = (uint8_t)(c[7] >> 1);
}

static void aesop_ot_pack3(uint8_t r[3], const uint16_t c[8])
{
  r[0] = (uint8_t)(c[0] | (c[1] << 3) | (c[2] << 6));
  r[1] = (uint8_t)((c[2] >> 2) | (c[3] << 1) | (c[4] << 4) | (c[5] << 7));
  r[2] = (uint8_t)((c[5] >> 1) | (c[6] << 2) | (c[7] << 5));
}

void emp_mlkem_aesop_ot_compress_poly(uint8_t *out, const int16_t in[256],
                                      unsigned d)
{
  MLK_ALIGN uint16_t t[MLKEM_N];
  unsigned i;
  if (d == 9)
  {
    aesop_ot_compress_coefficients(t, in, 9);
    for (i = 0; i < MLKEM_N / 8; i++)
    {
      aesop_ot_pack9(out + 9 * i, t + 8 * i);
    }
  }
  else /* d == 3; mlkem.h allows no other */
  {
    aesop_ot_compress_coefficients(t, in, 3);
    for (i = 0; i < MLKEM_N / 8; i++)
    {
      aesop_ot_pack3(out + 3 * i, t + 8 * i);
    }
  }
}

void emp_mlkem_aesop_ot_decompress_poly(int16_t out[256], const uint8_t *in,
                                        unsigned d)
{
  uint32_t acc = 0;
  unsigned bits = 0, i;
  size_t pos = 0;
  for (i = 0; i < MLKEM_N; i++)
  {
    while (bits < d)
    {
      acc |= (uint32_t)in[pos++] << bits;
      bits += 8;
    }
    out[i] = emp_mlkem_aesop_ot_decompress_coefficient((uint16_t)acc, d);
    acc >>= d;
    bits -= d;
  }
}

/* SampleNTT's parse (FIPS 203 Algorithm 7) of exactly the first
 * EMP_MLKEM_AESOP_OT_MATRIX_BYTES bytes of a matrix entry's SHAKE128 stream:
 * every 3 bytes give two 12-bit candidates, and r gets the first 256 below q,
 * in order. Every candidate is parsed, and accepted with a mask instead of a
 * branch: it is stored at the next free slot, which moves past it only if it is
 * below q. The work and the branches are then the same for every stream; the
 * store addresses still follow the count. Returns 1 if the bytes held 256. */
int emp_mlkem_aesop_ot_sample_ntt(int16_t r[256], const uint8_t *buf)
{
  int16_t slot[2 * (EMP_MLKEM_AESOP_OT_MATRIX_BYTES / 3)] = {0};
  uint32_t count = 0;
  unsigned pos, i;
  for (pos = 0; pos + 3 <= EMP_MLKEM_AESOP_OT_MATRIX_BYTES; pos += 3)
  {
    const uint32_t v0 = (buf[pos] | ((uint32_t)buf[pos + 1] << 8)) & 0xFFF;
    const uint32_t v1 = ((buf[pos + 1] >> 4) | ((uint32_t)buf[pos + 2] << 4));
    /* (v - q) >> 31 is 1 exactly when v < q. */
    slot[count] = (int16_t)v0;
    count += mlk_value_barrier_u32((v0 - MLKEM_Q) >> 31);
    slot[count] = (int16_t)v1;
    count += mlk_value_barrier_u32((v1 - MLKEM_Q) >> 31);
  }
  for (i = 0; i < MLKEM_N; i++)
  {
    r[i] = slot[i];
  }
  mlk_zeroize(slot, sizeof(slot));
  return count >= MLKEM_N;
}

#endif /* MLK_CONFIG_MULTILEVEL_WITH_SHARED */

/* ---- K-PKE at this level ------------------------------------------------- */

/* indcpa.c's file-local helpers. In a multi-level build it names them per
 * level, through MLK_ADD_PARAM_SET, and undefines the short names at its end;
 * these reach the same functions. */
#define aesop_ot_matvec_mul MLK_ADD_PARAM_SET(mlk_matvec_mul)
#define aesop_ot_keypair_getnoise_eta1 \
  MLK_ADD_PARAM_SET(mlk_keypair_getnoise_eta1)
#define aesop_ot_enc_getnoise_eta1_eta2 \
  MLK_ADD_PARAM_SET(mlk_enc_getnoise_eta1_eta2)
#define aesop_ot_polymat_permute_bitrev_to_custom \
  MLK_ADD_PARAM_SET(mlk_polymat_permute_bitrev_to_custom)

#define AESOP_OT_U_BYTES (32 * EMP_MLKEM_AESOP_OT_DU)

#if EMP_MLKEM_AESOP_OT_MATRIX_BYTES != \
    EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS * MLK_XOF_RATE
#error "mlkem.h's AESOPOT4 matrix read is not a whole number of SHAKE128 blocks"
#endif

/* KeyGen's matrix, A[i][j] = SampleNTT(rho || j || i) in the build's NTT-domain
 * order, as mlk_gen_matrix computes it, but for a rho that the receiver's
 * choice selects: every entry reads exactly EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS
 * blocks of its SHAKE128 stream, four entries at a time, and parses them with
 * emp_mlkem_aesop_ot_sample_ntt. They fall short of 256 coefficients with
 * probability 2^-105.15 per entry. Returns 1 if no entry fell short. Encrypt
 * keeps mlk_gen_matrix: its rho is the sender's own input. */
static int aesop_ot_gen_matrix(mlk_polymat *a, const uint8_t *rho)
{
  MLK_ALIGN uint8_t seed[4][MLK_ALIGN_UP(MLKEM_SYMBYTES + 2)];
  MLK_ALIGN uint8_t buf[4][MLK_ALIGN_UP(EMP_MLKEM_AESOP_OT_MATRIX_BYTES)];
  mlk_xof_x4_ctx xof;
  unsigned i, j;
  int full = 1;

  for (j = 0; j < 4; j++)
  {
    mlk_memcpy(seed[j], rho, MLKEM_SYMBYTES);
  }
  for (i = 0; i < MLKEM_K * MLKEM_K; i += 4)
  {
    /* Entry e is A[e / K][e % K]. The last group at K = 3 has one entry and
     * repeats it in the other lanes. */
    for (j = 0; j < 4; j++)
    {
      const unsigned e = i + j < MLKEM_K * MLKEM_K ? i + j : i;
      seed[j][MLKEM_SYMBYTES + 0] = (uint8_t)(e % MLKEM_K);
      seed[j][MLKEM_SYMBYTES + 1] = (uint8_t)(e / MLKEM_K);
    }
    mlk_xof_x4_init(&xof);
    mlk_xof_x4_absorb(&xof, seed, MLKEM_SYMBYTES + 2);
    mlk_xof_x4_squeezeblocks(buf, EMP_MLKEM_AESOP_OT_MATRIX_BLOCKS, &xof);
    mlk_xof_x4_release(&xof);
    for (j = 0; j < 4 && i + j < MLKEM_K * MLKEM_K; j++)
    {
      full &= emp_mlkem_aesop_ot_sample_ntt(
          a->vec[(i + j) / MLKEM_K].vec[(i + j) % MLKEM_K].coeffs, buf[j]);
    }
  }
  aesop_ot_polymat_permute_bitrev_to_custom(a);
  mlk_zeroize(seed, sizeof(seed));
  mlk_zeroize(buf, sizeof(buf));
  return full;
}

int EMP_MLKEM_FN(aesop_ot_canonical)(const uint8_t *bytes)
{
  uint32_t bad = 0;
  unsigned i;
  for (i = 0; i < MLKEM_POLYVECBYTES; i += 3)
  {
    const uint32_t a = bytes[i] | ((uint32_t)(bytes[i + 1] & 15) << 8);
    const uint32_t b = (bytes[i + 1] >> 4) | ((uint32_t)bytes[i + 2] << 4);
    /* (q - 1 - c) >> 31 is 1 exactly when c >= q. */
    bad |= ((uint32_t)(MLKEM_Q - 1) - a) >> 31;
    bad |= ((uint32_t)(MLKEM_Q - 1) - b) >> 31;
  }
  return bad == 0;
}

int EMP_MLKEM_FN(aesop_ot_keygen)(uint8_t *t_hat, uint8_t *s_hat,
                                  const uint8_t *rho, const uint8_t *noise)
{
  MLK_ALIGN mlk_polymat a;
  MLK_ALIGN mlk_polyvec s, e, t;
  MLK_ALIGN mlk_polyvec_mulcache s_cache;
  int ret = 0;

  if (!aesop_ot_gen_matrix(&a, rho))
  {
    ret = -1;
    goto cleanup;
  }
  aesop_ot_keypair_getnoise_eta1(&s, &e, noise);
  mlk_polyvec_ntt(&s);
  mlk_polyvec_ntt(&e);
  mlk_polyvec_mulcache_compute(&s_cache, &s);
  aesop_ot_matvec_mul(&t, &a, &s, &s_cache);
  mlk_polyvec_tomont(&t);
  mlk_polyvec_add(&t, &e);
  mlk_polyvec_reduce(&t);
  mlk_polyvec_reduce(&s);
  mlk_polyvec_tobytes(t_hat, &t);
  mlk_polyvec_tobytes(s_hat, &s);

cleanup:
  mlk_zeroize(&a, sizeof(a));
  mlk_zeroize(&s, sizeof(s));
  mlk_zeroize(&e, sizeof(e));
  mlk_zeroize(&t, sizeof(t));
  mlk_zeroize(&s_cache, sizeof(s_cache));
  return ret;
}

int EMP_MLKEM_FN(aesop_ot_encrypt)(uint8_t *ct, const uint8_t *rho,
                                   const uint8_t *t_hat, const uint8_t *m,
                                   const uint8_t *coins)
{
  MLK_ALIGN mlk_polymat at;
  MLK_ALIGN mlk_polyvec pk, sp, ep, b;
  MLK_ALIGN mlk_poly v, k, epp;
  MLK_ALIGN mlk_polyvec_mulcache sp_cache;
  unsigned j;

  if (!EMP_MLKEM_FN(aesop_ot_canonical)(t_hat))
  {
    return -1;
  }
  mlk_polyvec_frombytes(&pk, t_hat);
  mlk_poly_frommsg(&k, m);
  mlk_gen_matrix(&at, rho, 1 /* transpose */);
  aesop_ot_enc_getnoise_eta1_eta2(&sp, &ep, &epp, coins);
  mlk_polyvec_ntt(&sp);
  mlk_polyvec_mulcache_compute(&sp_cache, &sp);
  aesop_ot_matvec_mul(&b, &at, &sp, &sp_cache);
  mlk_polyvec_basemul_acc_montgomery_cached(&v, &pk, &sp, &sp_cache);
  mlk_polyvec_invntt_tomont(&b);
  mlk_poly_invntt_tomont(&v);
  mlk_polyvec_add(&b, &ep);
  mlk_poly_add(&v, &epp);
  mlk_poly_add(&v, &k);
  mlk_polyvec_reduce(&b);
  mlk_poly_reduce(&v);

  for (j = 0; j < MLKEM_K; j++)
  {
    emp_mlkem_aesop_ot_compress_poly(ct + AESOP_OT_U_BYTES * j,
                                     b.vec[j].coeffs, EMP_MLKEM_AESOP_OT_DU);
  }
  emp_mlkem_aesop_ot_compress_poly(ct + AESOP_OT_U_BYTES * MLKEM_K, v.coeffs,
                                   EMP_MLKEM_AESOP_OT_DV);

  mlk_zeroize(&sp_cache, sizeof(sp_cache));
  mlk_zeroize(&epp, sizeof(epp));
  mlk_zeroize(&k, sizeof(k));
  mlk_zeroize(&v, sizeof(v));
  mlk_zeroize(&b, sizeof(b));
  mlk_zeroize(&ep, sizeof(ep));
  mlk_zeroize(&pk, sizeof(pk));
  mlk_zeroize(&sp, sizeof(sp));
  mlk_zeroize(&at, sizeof(at));
  return 0;
}

int EMP_MLKEM_FN(aesop_ot_decrypt)(uint8_t *m, const uint8_t *ct,
                                   const uint8_t *s_hat)
{
  MLK_ALIGN mlk_polyvec b, s;
  MLK_ALIGN mlk_poly v, sb;
  MLK_ALIGN mlk_polyvec_mulcache b_cache;
  unsigned j;

  if (!EMP_MLKEM_FN(aesop_ot_canonical)(s_hat))
  {
    return -1;
  }
  for (j = 0; j < MLKEM_K; j++)
  {
    emp_mlkem_aesop_ot_decompress_poly(b.vec[j].coeffs,
                                       ct + AESOP_OT_U_BYTES * j,
                                       EMP_MLKEM_AESOP_OT_DU);
  }
  emp_mlkem_aesop_ot_decompress_poly(v.coeffs, ct + AESOP_OT_U_BYTES * MLKEM_K,
                                     EMP_MLKEM_AESOP_OT_DV);
  mlk_polyvec_frombytes(&s, s_hat);
  mlk_polyvec_ntt(&b);
  mlk_polyvec_mulcache_compute(&b_cache, &b);
  mlk_polyvec_basemul_acc_montgomery_cached(&sb, &s, &b, &b_cache);
  mlk_poly_invntt_tomont(&sb);
  mlk_poly_sub(&v, &sb);
  mlk_poly_reduce(&v);
  mlk_poly_tomsg(m, &v);

  mlk_zeroize(&b_cache, sizeof(b_cache));
  mlk_zeroize(&sb, sizeof(sb));
  mlk_zeroize(&v, sizeof(v));
  mlk_zeroize(&s, sizeof(s));
  mlk_zeroize(&b, sizeof(b));
  return 0;
}

#undef AESOP_OT_U_BYTES
#undef aesop_ot_matvec_mul
#undef aesop_ot_keypair_getnoise_eta1
#undef aesop_ot_enc_getnoise_eta1_eta2
#undef aesop_ot_polymat_permute_bitrev_to_custom

#endif /* EMP_OT_MLKEM_AESOP_OT_KPKE_H__ */
