#include "emp-ot/base_ot/aesop_ot/aesop_ot.h"

#include <openssl/crypto.h>
#include <cstring>
#include <vector>

namespace emp {

template <int Level>
AESOPOT_T<Level>::AESOPOT_T(IOChannel* io) {
  expecting(io != nullptr, "AESOPOT: null channel");
  this->io = io;
}

// One AESOPOT4 batch per object, under this OT's session id (OT::sid; an
// extension gives its base OT a derived child id).
template <int Level>
typename AESOPOT4_T<Level>::SessionId AESOPOT_T<Level>::begin_(int64_t length) {
  expecting(length > 0, "AESOPOT: the OT count must be positive");
  expecting(!used_, "AESOPOT: instance already consumed");
  used_ = true;
  fix_sid_();
  const block value = sid.value();
  typename AESOPOT4_T<Level>::SessionId id;
  static_assert(sizeof(id) == sizeof(value));
  std::memcpy(id.data(), &value, sizeof(value));
  return id;
}

template <int Level>
void AESOPOT_T<Level>::send(const block* data0, const block* data1, int64_t length) {
  using OT4 = AESOPOT4_T<Level>;
  expecting(data0 != nullptr && data1 != nullptr, "AESOPOT: null message buffer");
  const auto id = begin_(length);
  constexpr std::size_t half = sizeof(block);
  const auto n = static_cast<std::size_t>(length);
  // Value-initialized: an odd n's padding OT has zero messages.
  std::vector<typename OT4::Table> tables((n + 1) / 2);
  for (std::size_t p = 0; p < tables.size(); ++p)
    for (unsigned c = 0; c < 2; ++c)
      for (unsigned d = 0; d < 2; ++d) {
        auto& entry = tables[p][2 * c + d];
        std::memcpy(entry.data(), c ? &data1[2 * p] : &data0[2 * p], half);
        if (2 * p + 1 < n) std::memcpy(entry.data() + half, d ? &data1[2 * p + 1] : &data0[2 * p + 1], half);
      }
  OT4(io, id).send(tables);
  OPENSSL_cleanse(tables.data(), tables.size() * sizeof(typename OT4::Table));
}

template <int Level>
void AESOPOT_T<Level>::recv(block* data, const bool* b, int64_t length) {
  using OT4 = AESOPOT4_T<Level>;
  expecting(data != nullptr && b != nullptr, "AESOPOT: null buffer");
  const auto id = begin_(length);
  constexpr std::size_t half = sizeof(block);
  const auto n = static_cast<std::size_t>(length);
  const std::size_t pairs = (n + 1) / 2;
  std::vector<std::uint8_t> choices(pairs);
  std::vector<typename OT4::Message> received(pairs);
  // An odd n's padding OT has choice 0, and its output is dropped.
  for (std::size_t p = 0; p < pairs; ++p)
    choices[p] = static_cast<std::uint8_t>(2 * static_cast<unsigned>(b[2 * p]) +
                                           (2 * p + 1 < n ? static_cast<unsigned>(b[2 * p + 1]) : 0U));
  OT4(io, id).recv(received, choices);
  for (std::size_t p = 0; p < pairs; ++p) {
    std::memcpy(&data[2 * p], received[p].data(), half);
    if (2 * p + 1 < n) std::memcpy(&data[2 * p + 1], received[p].data() + half, half);
  }
  OPENSSL_cleanse(received.data(), received.size() * sizeof(typename OT4::Message));
  OPENSSL_cleanse(choices.data(), choices.size());
}

template class AESOPOT_T<512>;
template class AESOPOT_T<768>;
template class AESOPOT_T<1024>;

}  // namespace emp
