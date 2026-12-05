#!/usr/bin/env python3
"""Independent reference for OT4, the two-message 1-out-of-4 OT
(emp-ot/base_ot/aesop_ot/aesop_ot4.h, AESOPOT4).

The protocol as aesop_ot4.h states it, in the K-PKE profile that sends each offset
as its ByteEncode12 representation (384 k bytes), at (du, dv) = (9, 3), with
SHA3-256 for J, SHAKE256 for Hhat and Rijndael-256/256 for E (the receiver runs E,
the sender E^-1), over the K-PKE of ML-KEM-512, -768 or -1024 (module rank k = 2,
3, 4), each level under its own profile. The exact hash inputs are those documented
in emp-ot/base_ot/aesop_ot/aesop_ot4_detail.h.

Nothing here comes from the C++ code. hashlib supplies SHA3-256 and SHAKE256;
Rijndael-256 is written below from the Rijndael specification; the offset codec is
written below from FIPS 203's ByteEncode12; K-PKE is the integer reference in
ot4_kpke_reference.py. All seeds and secrets are PUBLIC test data and the code is
deliberately not constant time.
Run without arguments to check the checked-in JSON of every level; --write regenerates
it, and --level picks one level.
"""

import argparse
import hashlib
import json
from pathlib import Path

import ot4_kpke_reference as kpke

Q = 3329
PROFILES = {
    512: b"aesop:ot4:two-message:byteencode12-offset:kpke-du9-dv3:sha3-256:shake256:rijndael256:v2",
    768: b"aesop:ot4:two-message:byteencode12-offset:kpke768-du9-dv3:sha3-256:shake256:rijndael256:v2",
    1024: b"aesop:ot4:two-message:byteencode12-offset:kpke1024-du9-dv3:sha3-256:shake256:rijndael256:v2",
}


def coefficients_of(level):
    return 256 * kpke.LEVELS[level][0]


def offset_bytes(level):
    return 384 * kpke.LEVELS[level][0]


def fixture_path(level):
    name = "ot4_fixtures.json" if level == 512 else f"ot4_{level}_fixtures.json"
    return Path(__file__).with_name(name)


def require(condition, message):
    if not condition:
        raise ValueError(message)


# ---------- Rijndael-256/256 from the specification ----------

def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def gmul(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a, b = xtime(a), b >> 1
    return result


def make_sbox():
    """Inversion in GF(2^8), then the affine map."""
    box = []
    for x in range(256):
        inverse = next((y for y in range(1, 256) if gmul(x, y) == 1), 0) if x else 0
        value = inverse
        for i in range(1, 5):
            value ^= ((inverse << i) | (inverse >> (8 - i))) & 0xFF
        box.append(value ^ 0x63)
    return box


SBOX = make_sbox()
INVERSE_SBOX = [SBOX.index(x) for x in range(256)]
SHIFTS = (0, 1, 3, 4)   # ShiftRows for an eight-column state


def round_keys(key):
    """Nk = 8, Nb = 8: 120 words, 15 round keys of 32 bytes."""
    require(len(key) == 32, "Rijndael-256 key must be 32 bytes")
    words = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    rcon = 1
    for i in range(8, 120):
        t = list(words[i - 1])
        if i % 8 == 0:
            t = [SBOX[t[1]] ^ rcon, SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]]
            rcon = xtime(rcon)
        elif i % 8 == 4:
            t = [SBOX[b] for b in t]
        words.append([words[i - 8][j] ^ t[j] for j in range(4)])
    return [bytes(b for word in words[8 * r:8 * r + 8] for b in word) for r in range(15)]


def mix_columns(state, matrix):
    out = []
    for c in range(8):
        column = state[4 * c:4 * c + 4]
        out.extend(gmul(column[r], matrix[0]) ^ gmul(column[(r + 1) % 4], matrix[1]) ^
                   gmul(column[(r + 2) % 4], matrix[2]) ^ gmul(column[(r + 3) % 4], matrix[3])
                   for r in range(4))
    return out


def rijndael256_encrypt(key, block):
    require(len(block) == 32, "Rijndael-256 block must be 32 bytes")
    keys = round_keys(key)
    state = [b ^ k for b, k in zip(block, keys[0])]
    for round_ in range(1, 15):
        state = [SBOX[state[4 * ((c + SHIFTS[r]) % 8) + r]] for c in range(8) for r in range(4)]
        if round_ < 14:
            state = mix_columns(state, (2, 3, 1, 1))
        state = [b ^ k for b, k in zip(state, keys[round_])]
    return bytes(state)


def rijndael256_decrypt(key, block):
    require(len(block) == 32, "Rijndael-256 block must be 32 bytes")
    keys = round_keys(key)
    state = list(block)
    for round_ in range(14, 0, -1):
        state = [b ^ k for b, k in zip(state, keys[round_])]
        if round_ < 14:
            state = mix_columns(state, (14, 11, 13, 9))
        unshifted = [0] * 32
        for c in range(8):
            for r in range(4):
                unshifted[4 * ((c + SHIFTS[r]) % 8) + r] = INVERSE_SBOX[state[4 * c + r]]
        state = unshifted
    return bytes(b ^ k for b, k in zip(state, keys[0]))


KNOWN_ANSWERS = [
    # Bouncy Castle RijndaelTest, vector 21: RijndaelEngine(256), 256-bit key.
    ("2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe",
     "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8",
     "a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a"),
    # The Design of Rijndael, appendix B.3: E(0) and E(E(0)) under the zero key.
    ("00" * 32, "00" * 32, "c6227e7740b7e53b5cb77865278eab0726f62366d9aabad908936123a1fc8af3"),
    ("00" * 32, "c6227e7740b7e53b5cb77865278eab0726f62366d9aabad908936123a1fc8af3",
     "9843e807319c32ad1ea3935ef56a2ba96e4bf19c30e47d88a2b97cbbf2e159e7"),
]


# ---------- OT4's encodings and hashes ----------

def encode_offset(coefficients):
    """ByteEncode12 of the 256 k residues: each pair (x, y) as x, then y, in 12 bits each."""
    require(len(coefficients) in (512, 768, 1024) and all(0 <= x < Q for x in coefficients),
            "an offset is 256 k canonical residues")
    out = bytearray()
    for x, y in zip(coefficients[0::2], coefficients[1::2]):
        out += bytes((x % 256, x // 256 + 16 * (y % 16), y // 16))
    return bytes(out)


def decode_offset(encoded):
    """The 256 k residues, or None if any raw 12-bit value is 3329 or more."""
    require(len(encoded) in (768, 1152, 1536), "an offset is 384 k bytes")
    values = []
    for k in range(0, len(encoded), 3):
        b0, b1, b2 = encoded[k:k + 3]
        values += [b0 + 256 * (b1 % 16), b1 // 16 + 16 * b2]
    return values if all(v < Q for v in values) else None


def string(data):
    require(len(data) < 1 << 16, "string too long")
    return len(data).to_bytes(2, "little") + data


def tag(sid, m, level):
    require(len(sid) == 16 and m > 0, "invalid invocation tag")
    return string(PROFILES[level]) + sid + m.to_bytes(8, "little")


def j_input(sid, m, i, a, encoded_offset, level=512):
    require(1 <= i <= m and 0 <= a < 4 and len(encoded_offset) == offset_bytes(level), "invalid J query")
    return string(b"aesop:ot4:J") + tag(sid, m, level) + i.to_bytes(8, "little") + bytes((a,)) + encoded_offset


def j_hash(sid, m, i, a, encoded_offset, level=512):
    return hashlib.sha3_256(j_input(sid, m, i, a, encoded_offset, level)).digest()


def hhat_input(sid, m, i, a, anchor, level=512):
    require(1 <= i <= m and 0 <= a < 4 and len(anchor) == 32, "invalid Hhat query")
    return string(b"aesop:ot4:Hhat") + tag(sid, m, level) + i.to_bytes(8, "little") + bytes((a,)) + anchor


def hhat(sid, m, i, a, anchor, level=512):
    """rho, then 256 k residues parsed from the rest of the SHAKE256 stream."""
    xof = hashlib.shake_256(hhat_input(sid, m, i, a, anchor, level))
    length = 2048
    stream = xof.digest(length)
    rho, position, residues = stream[:32], 32, []
    coefficients = coefficients_of(level)
    while len(residues) < coefficients:
        if position + 3 > len(stream):
            length *= 2
            stream = xof.digest(length)
        b0, b1, b2 = stream[position:position + 3]
        position += 3
        for value in (b0 + 256 * (b1 % 16), b1 // 16 + 16 * b2):
            if value < Q and len(residues) < coefficients:
                residues.append(value)
    return rho, residues


def flatten(vector):
    return [x for polynomial in vector for x in polynomial]


def as_vector(coefficients):
    return kpke.encode_vector([coefficients[k:k + 256] for k in range(0, len(coefficients), 256)])


def request(sid, m, i, b, anchor, noise, level=512):
    """Receiver, instance i: ByteEncode12(r) || z, and the secret vector."""
    rho, h = hhat(sid, m, i, b, anchor, level)
    public, secret = kpke.generate(rho, noise, level)
    t = flatten(kpke.decode_vector(public, level))
    encoded_offset = encode_offset([(x - y) % Q for x, y in zip(t, h)])
    z = rijndael256_encrypt(j_hash(sid, m, i, b, encoded_offset, level), anchor)
    return encoded_offset + z, secret


def reply(sid, m, i, a, encoded_offset, z, entry, coins, level=512):
    """Sender, the ciphertext of T_i[a]."""
    r = decode_offset(encoded_offset)
    require(r is not None, "invalid offset")
    anchor = rijndael256_decrypt(j_hash(sid, m, i, a, encoded_offset, level), z)
    rho, h = hhat(sid, m, i, a, anchor, level)
    return kpke.encrypt(rho, as_vector([(x + y) % Q for x, y in zip(r, h)]), entry, coins, level)


# ---------- fixtures ----------

def derive(label, length):
    return hashlib.shake_256(b"aesop:ot4:fixture:" + label.encode()).digest(length)


def self_check():
    for key, plaintext, ciphertext in KNOWN_ANSWERS:
        key, plaintext, ciphertext = (bytes.fromhex(x) for x in (key, plaintext, ciphertext))
        require(rijndael256_encrypt(key, plaintext) == ciphertext, "Rijndael-256 encryption known answer")
        require(rijndael256_decrypt(key, ciphertext) == plaintext, "Rijndael-256 decryption known answer")
    for n in range(8):
        key, block = derive(f"cipher-key-{n}", 32), derive(f"cipher-block-{n}", 32)
        require(rijndael256_decrypt(key, rijndael256_encrypt(key, block)) == block, "Rijndael-256 round trip")
    for coefficients in (512, 768, 1024):
        require(decode_offset(encode_offset([0] * coefficients)) == [0] * coefficients, "zero offset")
        require(encode_offset([Q - 1] * coefficients) == bytes((0x00, 0x0d, 0xd0)) * (coefficients // 2),
                "the largest offset: 3328 = 0xd00 in every 12-bit field")
        require(encode_offset(list(range(coefficients))) == as_vector(list(range(coefficients))),
                "the offset codec is the K-PKE reference's ByteEncode12")


def offset_cases(level):
    coefficients, size = coefficients_of(level), offset_bytes(level)
    independent = [int.from_bytes(derive(f"offset-{j}", 4), "little") % Q for j in range(coefficients)]
    cases = []
    for name, values in (("zero", [0] * coefficients), ("largest, every residue 3328", [Q - 1] * coefficients),
                         ("independent", independent)):
        encoded = encode_offset(values)
        require(decode_offset(encoded) == values, f"offset round trip: {name}")
        cases.append({"id": name, "vector": as_vector(values).hex(), "offset": encoded.hex(), "valid": True})
    first_3329 = bytes((0x01, 0x0d, 0x00)) + encode_offset([0] * coefficients)[3:]   # 3329 = 0xd01, then 0
    last_3329 = encode_offset([0] * coefficients)[:-3] + bytes((0x00, 0x10, 0xd0))   # 0, then 3329 last
    for name, encoded in (("the first residue 3329", first_3329), ("the last residue 3329", last_3329),
                          ("all ones, every field 4095", bytes((255,)) * size)):
        require(decode_offset(encoded) is None, f"invalid offset accepted: {name}")
        cases.append({"id": name, "offset": encoded.hex(), "valid": False})
    return cases


def hash_cases(level):
    cases = []
    for sid_label, m, i, a in (("hash-sid-1", 1, 1, 0), ("hash-sid-64", 64, 64, 3), ("hash-sid-5", 5, 2, 1)):
        sid = derive(sid_label, 16)
        encoded_offset = encode_offset([int.from_bytes(derive(f"{sid_label}-r{j}", 4), "little") % Q
                                        for j in range(coefficients_of(level))])
        anchor = derive(f"{sid_label}-anchor", 32)
        rho, h = hhat(sid, m, i, a, anchor, level)
        cases.append({"sid": sid.hex(), "m": m, "i": i, "a": a, "offset": encoded_offset.hex(),
                      "anchor": anchor.hex(),
                      "j_input": j_input(sid, m, i, a, encoded_offset, level).hex(),
                      "j": j_hash(sid, m, i, a, encoded_offset, level).hex(),
                      "hhat_input": hhat_input(sid, m, i, a, anchor, level).hex(),
                      "rho": rho.hex(), "h": as_vector(h).hex()})
    return cases


def run_transcript(label, choices, level):
    """A whole deterministic transcript: every input is derived from the label."""
    k = kpke.LEVELS[level][0]
    size = offset_bytes(level)
    m = len(choices)
    t = {"sid": derive(f"{label}-sid", 16),
         "tables": [[derive(f"{label}-table-{i}-{a}", 32) for a in range(4)] for i in range(1, m + 1)],
         "anchors": [derive(f"{label}-anchor-{i}", 32) for i in range(1, m + 1)],
         "noise": [derive(f"{label}-noise-{i}", 32) for i in range(1, m + 1)],
         "coins": [[derive(f"{label}-coins-{i}-{a}", 32) for a in range(4)] for i in range(1, m + 1)]}
    sid, tables = t["sid"], t["tables"]
    entries, secrets = zip(*(request(sid, m, i + 1, choices[i], t["anchors"][i], t["noise"][i], level)
                             for i in range(m)))
    t["request"] = b"".join(entries)
    require(len(t["request"]) == (size + 32) * m, "request length")
    t["ciphertexts"] = [reply(sid, m, i + 1, a, entries[i][:size], entries[i][size:], tables[i][a],
                              t["coins"][i][a], level) for i in range(m) for a in range(4)]
    t["reply"] = b"".join(t["ciphertexts"])
    require(len(t["reply"]) == 4 * 32 * (9 * k + 3) * m, "reply length")
    t["outputs"] = [kpke.decrypt(secrets[i], t["ciphertexts"][4 * i + choices[i]], level) for i in range(m)]
    require(t["outputs"] == [tables[i][choices[i]] for i in range(m)], "the receiver must get its selected entries")
    return t


def transcript(label, choices, level):
    t = run_transcript(label, choices, level)
    return {"id": label, "sid": t["sid"].hex(), "m": len(choices), "choices": list(choices),
            "tables": [[x.hex() for x in row] for row in t["tables"]],
            "anchors": [x.hex() for x in t["anchors"]], "noise": [x.hex() for x in t["noise"]],
            "coins": [[x.hex() for x in row] for row in t["coins"]],
            "request": t["request"].hex(),
            "reply_sha3_256": hashlib.sha3_256(t["reply"]).hexdigest(),
            "first_ciphertext": t["ciphertexts"][0].hex(),
            "outputs": [x.hex() for x in t["outputs"]]}


def digest_choices(label, m):
    return [x % 4 for x in derive(f"{label}-choices", m)]


def digest_transcript(label, m, level):
    """A longer transcript, given by its digests alone: its inputs are derived from
    the label as transcript() derives them, and its choices by digest_choices."""
    t = run_transcript(label, digest_choices(label, m), level)
    return {"id": label, "m": m,
            "request_sha3_256": hashlib.sha3_256(t["request"]).hexdigest(),
            "reply_sha3_256": hashlib.sha3_256(t["reply"]).hexdigest(),
            "outputs_sha3_256": hashlib.sha3_256(b"".join(t["outputs"])).hexdigest()}


def make_fixtures(level):
    kpke.self_check()
    self_check()
    k = kpke.LEVELS[level][0]
    residues, size, ciphertext = 256 * k, offset_bytes(level), 32 * (9 * k + 3)
    return {
        "schema": "aesop-ot4-two-message-fixture-v2",
        "profile": PROFILES[level].decode(),
        "cipher_known_answers": ["Bouncy Castle RijndaelTest, vector 21",
                                 "The Design of Rijndael, appendix B.3"],
        "encodings": {
            "str(s)": "u16 little-endian byte length, then s",
            "D": "str(profile) || SID (16 bytes) || u64le(m)",
            "J": f"SHA3-256(str('aesop:ot4:J') || D || u64le(i) || u8(a) || offset ({size} bytes))",
            "Hhat": "SHAKE256(str('aesop:ot4:Hhat') || D || u64le(i) || u8(a) || anchor (32 bytes)): "
                    f"rho = first 32 bytes, then {residues} residues by FIPS 203 SampleNTT parsing",
            "E": "Rijndael-256/256 under the key J: the receiver sends z = E(anchor), the sender "
                 "recovers each branch's anchor as E^-1(z)",
            "offset": f"ByteEncode12 of r's {residues} residues in K-PKE public-vector order ({size} bytes); "
                      "valid only if every raw 12-bit value is below 3329",
            "vector": f"ByteEncode12 of the {residues} residues in K-PKE public-vector order",
            "request": f"per instance i = 1..m: offset || z ({size + 32} bytes)",
            "reply": f"per (i, a), a = 0..3: K-PKE ciphertext, compressed u then v ({ciphertext} bytes)"},
        "scope": "Public test fixtures generated independently in Python; not a security claim",
        "generator": "test/aesop_ot/ot4_reference.py",
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "offsets": offset_cases(level),
        "hashes": hash_cases(level),
        "transcripts": [transcript("all-four-choices", (0, 1, 2, 3), level),
                        transcript("one-instance", (2,), level)],
        # Seven instances cross the receiver's groups of four; 64 are one
        # SoftSpoken bootstrap.
        "digest_transcripts": [digest_transcript("seven-instances", 7, level),
                               digest_transcript("one-bootstrap", 64, level)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the checked-in fixture JSON")
    parser.add_argument("--level", type=int, choices=sorted(PROFILES), action="append",
                        help="an ML-KEM level (repeatable; default: all)")
    args = parser.parse_args()
    for level in args.level or sorted(PROFILES):
        expected, path = make_fixtures(level), fixture_path(level)
        if args.write:
            path.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
            print(f"wrote OT4 fixtures to {path}")
        else:
            actual = json.loads(path.read_text(encoding="utf-8"))
            require(actual == expected, f"checked-in OT4 fixtures differ from the independent reference: {path.name}")
            print(f"OT4 reference, ML-KEM-{level}: Rijndael-256 known answers, offsets, hashes and four "
                  "transcripts match")


if __name__ == "__main__":
    main()
