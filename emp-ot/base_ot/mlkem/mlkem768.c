/* ML-KEM-768 for the BMM base OT (see mlkem_level.h, mlkem_config.h), and
 * AESOPOT4's K-PKE at this level (aesop_ot_kpke.h). */
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#include "emp-ot/base_ot/mlkem/mlkem_level.h"
#include "emp-ot/base_ot/mlkem/aesop_ot_kpke.h"
