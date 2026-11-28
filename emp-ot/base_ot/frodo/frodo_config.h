#ifndef EMP_OT_FRODO_CONFIG_H__
#define EMP_OT_FRODO_CONFIG_H__

/* Internal header: the build configuration of the vendored FrodoKEM code
 * (third_party/frodokem), included before any of its files. Its config.h
 * takes the operating system, the target architecture, the implementation
 * and the way matrix A is generated from these macros (the ones its Makefile
 * passes with -D):
 *   - Unix-like OS;
 *   - FrodoKEM's x64 implementation (AVX2 intrinsics) on x86-64 when the
 *     build targets AVX2, its portable optimized implementation otherwise
 *     (and always with EMP_OT_FRODO_PORTABLE);
 *   - A generated with AES-128 (FrodoKEM-AES), through OpenSSL's AES. */

#define NIX

#if defined(__x86_64__) || defined(_M_X64)
  #define _AMD64_
  #if defined(__AVX2__) && !defined(EMP_OT_FRODO_PORTABLE)
    #define _FAST_
  #else
    #define _FAST_GENERIC_
  #endif
#elif defined(__aarch64__) || defined(_M_ARM64)
  #define _ARM_
  #define _FAST_GENERIC_
#else
  #error "emp-ot builds FrodoKEM for x86-64 and AArch64 only"
#endif

#define _AES128_FOR_A_
#define _USE_OPENSSL_

#endif /* EMP_OT_FRODO_CONFIG_H__ */
