/* The level-independent part of the vendored FrodoKEM code, compiled once for
 * the three FrodoPKE levels (frodo640.c, frodo976.c, frodo1344.c): SHAKE, the
 * OpenSSL AES helpers, and packing and memory clearing. Their symbols are
 * renamed by frodo_namespace.h. util.c comes last: it defines a min() macro
 * that the system and OpenSSL headers the others include must not see. */
#include "emp-ot/base_ot/frodo/frodo_config.h"
#include "emp-ot/base_ot/frodo/frodo_namespace.h"

#include "common/sha3/fips202.c"
#include "common/aes/aes_openssl.c"
#include "FrodoKEM/src/util.c"
