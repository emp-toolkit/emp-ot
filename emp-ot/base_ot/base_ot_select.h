#ifndef EMP_OT_BASE_OT_SELECT_H__
#define EMP_OT_BASE_OT_SELECT_H__

// Runtime base-OT selection. The OT-extension backends (IKNP, SoftSpoken,
// Ferret) take a polymorphic `std::unique_ptr<OT>` base OT; this enum +
// factory let a consumer pick one at run time (per instance) instead of
// editing a compile-time *BaseOT alias. The extension's own runtime guard
// (OTExtension: malicious_ && !base_ot->is_malicious_secure()) still applies.

#include <memory>
#include "emp-ot/ot.h"
#include "emp-ot/base_ot/co.h"
#include "emp-ot/base_ot/pvw.h"
#include "emp-ot/base_ot/csw.h"
#include "emp-ot/base_ot/bmm.h"
#include "emp-ot/base_ot/bmm_frodo.h"
#include "emp-ot/base_ot/aesop_ot/aesop_ot.h"

namespace emp {

// CSW = CDH/EC "Blazing Fast" OT; BMM / BMM768 / BMM1024 = lattice (2022/415
// over ML-KEM-512 / -768 / -1024); BMMFrodo640 / BMMFrodo976 / BMMFrodo1344 =
// the same OT over FrodoPKE-640 / -976 / -1344; CO = Chou-Orlandi
// (semi-honest); PVW = Peikert-Vaikuntanathan-Waters; AESOPOT / AESOPOT768 /
// AESOPOT1024 = AESOP's two-message 1-out-of-4 OT over the K-PKE of ML-KEM-512
// / -768 / -1024, which runs binary OTs 2p and 2p+1 as one of them
// (aesop_ot.h).
//
// DefaultBaseOT is the library's one base OT switch: every construction
// that needs base OTs runs this one unless it is given another. That is the
// bootstrap of IKNP, SoftSpoken, Ferret and SilentFerret, and through Ferret
// of F2kVOLE and FpVOLE, and the OTs of FpVOLE's base sVOLE. Change it here,
// and rebuild, to swap all of them; the choice shapes the transcript, so both
// parties must build with the same one. A malicious-mode extension needs it
// malicious-secure.
using DefaultBaseOT = AESOPOT;

enum class BaseOtKind { CSW, BMM, CO, PVW, BMM768, BMM1024,
                        BMMFrodo640, BMMFrodo976, BMMFrodo1344,
                        AESOPOT, AESOPOT768, AESOPOT1024 };

inline std::unique_ptr<OT> make_base_ot(BaseOtKind kind, IOChannel* io) {
  switch (kind) {
    case BaseOtKind::CSW: return std::make_unique<CSW>(io);
    case BaseOtKind::BMM: return std::make_unique<BMM>(io);
    case BaseOtKind::CO:  return std::make_unique<CO>(io);
    case BaseOtKind::PVW: return std::make_unique<PVW>(io);
    case BaseOtKind::BMM768:  return std::make_unique<BMM768>(io);
    case BaseOtKind::BMM1024: return std::make_unique<BMM1024>(io);
    case BaseOtKind::BMMFrodo640:  return std::make_unique<BMMFrodo640>(io);
    case BaseOtKind::BMMFrodo976:  return std::make_unique<BMMFrodo976>(io);
    case BaseOtKind::BMMFrodo1344: return std::make_unique<BMMFrodo1344>(io);
    case BaseOtKind::AESOPOT:     return std::make_unique<AESOPOT>(io);
    case BaseOtKind::AESOPOT768:  return std::make_unique<AESOPOT768>(io);
    case BaseOtKind::AESOPOT1024: return std::make_unique<AESOPOT1024>(io);
  }
  expecting(false, "make_base_ot: invalid BaseOtKind");
  return nullptr;
}

}  // namespace emp

#endif  // EMP_OT_BASE_OT_SELECT_H__
