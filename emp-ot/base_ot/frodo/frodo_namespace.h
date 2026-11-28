#ifndef EMP_OT_FRODO_NAMESPACE_H__
#define EMP_OT_FRODO_NAMESPACE_H__

/* Internal header: private names for every external symbol of the vendored
 * FrodoKEM code (third_party/frodokem), included before any of its files.
 * Its functions are global and generically named (shake128, handleErrors,
 * frodo_pack, ...), so without this libemp-ot would export names that clash
 * with any other copy of the same code linked into a program.
 *
 * The level-independent code (frodo_shared.c) is compiled once. The matrix
 * and noise functions depend on the parameter set and are compiled once per
 * level (frodo_level.h), so their names carry the level, EMP_FRODO_LEVEL. */

/* util.c */
#define frodo_pack               emp_ot_frodo_pack
#define frodo_unpack             emp_ot_frodo_unpack
#define ct_verify                emp_ot_frodo_ct_verify
#define ct_select                emp_ot_frodo_ct_select
#define clear_bytes              emp_ot_frodo_clear_bytes

/* common/sha3/fips202.c */
#define KeccakF1600_StatePermute emp_ot_frodo_KeccakF1600_StatePermute
#define shake128_absorb          emp_ot_frodo_shake128_absorb
#define shake128_squeezeblocks   emp_ot_frodo_shake128_squeezeblocks
#define shake128                 emp_ot_frodo_shake128
#define shake256_absorb          emp_ot_frodo_shake256_absorb
#define shake256_squeezeblocks   emp_ot_frodo_shake256_squeezeblocks
#define shake256                 emp_ot_frodo_shake256

/* common/aes/aes_openssl.c */
#define handleErrors             emp_ot_frodo_handleErrors
#define AES128_free_schedule     emp_ot_frodo_AES128_free_schedule
#define AES256_free_schedule     emp_ot_frodo_AES256_free_schedule

/* noise.c and frodo_macrify.c, per level */
#if defined(EMP_FRODO_LEVEL)
  #define EMP_FRODO_NAME_(level, name) emp_ot_frodo##level##_##name
  #define EMP_FRODO_NAME(level, name)  EMP_FRODO_NAME_(level, name)
  #define frodo_sample_n           EMP_FRODO_NAME(EMP_FRODO_LEVEL, sample_n)
  #define frodo_mul_add_as_plus_e  EMP_FRODO_NAME(EMP_FRODO_LEVEL, mul_add_as_plus_e)
  #define frodo_mul_add_sa_plus_e  EMP_FRODO_NAME(EMP_FRODO_LEVEL, mul_add_sa_plus_e)
  #define frodo_mul_add_sb_plus_e  EMP_FRODO_NAME(EMP_FRODO_LEVEL, mul_add_sb_plus_e)
  #define frodo_mul_bs             EMP_FRODO_NAME(EMP_FRODO_LEVEL, mul_bs)
  #define frodo_add                EMP_FRODO_NAME(EMP_FRODO_LEVEL, add)
  #define frodo_sub                EMP_FRODO_NAME(EMP_FRODO_LEVEL, sub)
  #define frodo_key_encode         EMP_FRODO_NAME(EMP_FRODO_LEVEL, key_encode)
  #define frodo_key_decode         EMP_FRODO_NAME(EMP_FRODO_LEVEL, key_decode)
#endif

#endif /* EMP_OT_FRODO_NAMESPACE_H__ */
