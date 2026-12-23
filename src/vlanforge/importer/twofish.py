"""Pure-Python Twofish-128 block cipher and EAX authenticated encryption mode."""

from __future__ import annotations

import hmac
import struct

_Q0_T = (
    (0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4),
    (0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD),
    (0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1),
    (0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA),
)

_Q1_T = (
    (0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5),
    (0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8),
    (0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF),
    (0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA),
)

_MDS_MATRIX = (
    (0x01, 0xEF, 0x5B, 0x5B),
    (0x5B, 0xEF, 0xEF, 0x01),
    (0xEF, 0x5B, 0x01, 0xEF),
    (0xEF, 0x01, 0xEF, 0x5B),
)

_RS_MATRIX = (
    (0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E),
    (0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5),
    (0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19),
    (0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03),
)


def _gf_mul(a: int, b: int, poly: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= poly & 0xFF
        b >>= 1
    return res


def _build_q_table(tables: tuple[tuple[int, ...], ...]) -> tuple[int, ...]:
    t0, t1, t2, t3 = tables
    out: list[int] = []
    for x in range(256):
        a0 = x >> 4
        b0 = x & 0xF
        a1 = a0 ^ b0
        b1 = a0 ^ (((b0 >> 1) | ((b0 & 1) << 3)) & 0xF) ^ ((a0 << 3) & 0xF)
        a2, b2 = t0[a1], t1[b1]
        a3 = a2 ^ b2
        b3 = a2 ^ (((b2 >> 1) | ((b2 & 1) << 3)) & 0xF) ^ ((a2 << 3) & 0xF)
        a4, b4 = t2[a3], t3[b3]
        out.append((b4 << 4) | a4)
    return tuple(out)


_Q0 = _build_q_table(_Q0_T)
_Q1 = _build_q_table(_Q1_T)

_MDS_T = tuple(
    tuple(
        _gf_mul(_MDS_MATRIX[0][col], byte, 0x169)
        | (_gf_mul(_MDS_MATRIX[1][col], byte, 0x169) << 8)
        | (_gf_mul(_MDS_MATRIX[2][col], byte, 0x169) << 16)
        | (_gf_mul(_MDS_MATRIX[3][col], byte, 0x169) << 24)
        for byte in range(256)
    )
    for col in range(4)
)


def _rol32(val: int, bits: int) -> int:
    return ((val << bits) | (val >> (32 - bits))) & 0xFFFFFFFF


def _ror32(val: int, bits: int) -> int:
    return ((val >> bits) | (val << (32 - bits))) & 0xFFFFFFFF


def _rs_word(chunk: bytes) -> int:
    out = 0
    for row_idx, row in enumerate(_RS_MATRIX):
        acc = 0
        for coeff, byte in zip(row, chunk, strict=True):
            acc ^= _gf_mul(coeff, byte, 0x14D)
        out |= acc << (8 * row_idx)
    return out


def _h128(x: int, l_words: tuple[int, int]) -> int:
    l0, l1 = l_words
    x0 = x & 0xFF
    x1 = (x >> 8) & 0xFF
    x2 = (x >> 16) & 0xFF
    x3 = (x >> 24) & 0xFF

    y0 = _Q1[_Q0[_Q0[x0] ^ (l1 & 0xFF)] ^ (l0 & 0xFF)]
    y1 = _Q0[_Q0[_Q1[x1] ^ ((l1 >> 8) & 0xFF)] ^ ((l0 >> 8) & 0xFF)]
    y2 = _Q1[_Q1[_Q0[x2] ^ ((l1 >> 16) & 0xFF)] ^ ((l0 >> 16) & 0xFF)]
    y3 = _Q0[_Q1[_Q1[x3] ^ ((l1 >> 24) & 0xFF)] ^ ((l0 >> 24) & 0xFF)]

    return _MDS_T[0][y0] ^ _MDS_T[1][y1] ^ _MDS_T[2][y2] ^ _MDS_T[3][y3]


class Twofish128:
    """Twofish-128 block cipher (16-byte key, 16-byte block)."""

    def __init__(self, key: bytes) -> None:
        if len(key) != 16:
            raise ValueError("Twofish128 requires a 16-byte key.")

        m0, m1, m2, m3 = struct.unpack("<4I", key)
        m_even = (m0, m2)
        m_odd = (m1, m3)
        s_words = (_rs_word(key[8:16]), _rs_word(key[0:8]))

        self._subkeys: list[int] = [0] * 40
        rho = 0x01010101
        for i in range(20):
            a = _h128((2 * i * rho) & 0xFFFFFFFF, m_even)
            b = _rol32(_h128(((2 * i + 1) * rho) & 0xFFFFFFFF, m_odd), 8)
            self._subkeys[2 * i] = (a + b) & 0xFFFFFFFF
            self._subkeys[2 * i + 1] = _rol32((a + 2 * b) & 0xFFFFFFFF, 9)

        s0, s1 = s_words
        self._sbox0 = [
            _MDS_T[0][_Q1[_Q0[_Q0[x] ^ (s1 & 0xFF)] ^ (s0 & 0xFF)]] for x in range(256)
        ]
        self._sbox1 = [
            _MDS_T[1][_Q0[_Q0[_Q1[x] ^ ((s1 >> 8) & 0xFF)] ^ ((s0 >> 8) & 0xFF)]]
            for x in range(256)
        ]
        self._sbox2 = [
            _MDS_T[2][_Q1[_Q1[_Q0[x] ^ ((s1 >> 16) & 0xFF)] ^ ((s0 >> 16) & 0xFF)]]
            for x in range(256)
        ]
        self._sbox3 = [
            _MDS_T[3][_Q0[_Q1[_Q1[x] ^ ((s1 >> 24) & 0xFF)] ^ ((s0 >> 24) & 0xFF)]]
            for x in range(256)
        ]

    def encrypt_block(self, block: bytes) -> bytes:
        """Encrypt a single 16-byte block."""
        if len(block) != 16:
            raise ValueError("Block must be exactly 16 bytes.")

        k = self._subkeys
        sb0, sb1, sb2, sb3 = self._sbox0, self._sbox1, self._sbox2, self._sbox3

        r0, r1, r2, r3 = struct.unpack("<4I", block)
        r0 ^= k[0]
        r1 ^= k[1]
        r2 ^= k[2]
        r3 ^= k[3]

        for rnd in range(16):
            t0 = sb0[r0 & 0xFF] ^ sb1[(r0 >> 8) & 0xFF] ^ sb2[(r0 >> 16) & 0xFF] ^ sb3[r0 >> 24]
            r1_rot = ((r1 << 8) | (r1 >> 24)) & 0xFFFFFFFF
            t1 = (
                sb0[r1_rot & 0xFF]
                ^ sb1[(r1_rot >> 8) & 0xFF]
                ^ sb2[(r1_rot >> 16) & 0xFF]
                ^ sb3[r1_rot >> 24]
            )
            f0 = (t0 + t1 + k[2 * rnd + 8]) & 0xFFFFFFFF
            f1 = (t0 + 2 * t1 + k[2 * rnd + 9]) & 0xFFFFFFFF
            new_r2 = _ror32(r2 ^ f0, 1)
            new_r3 = _rol32(r3, 1) ^ f1
            r0, r1, r2, r3 = new_r2, new_r3, r0, r1

        # Undo final swap and apply output whitening
        c0 = r2 ^ k[4]
        c1 = r3 ^ k[5]
        c2 = r0 ^ k[6]
        c3 = r1 ^ k[7]
        return struct.pack("<4I", c0, c1, c2, c3)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=False))


def _gf128_dbl(block: bytes) -> bytes:
    val = int.from_bytes(block, "big")
    msb = (val >> 127) & 1
    val = (val << 1) & ((1 << 128) - 1)
    if msb:
        val ^= 0x87
    return val.to_bytes(16, "big")


def _omac1(cipher: Twofish128, tag_index: int, message: bytes) -> bytes:
    l_block = cipher.encrypt_block(b"\x00" * 16)
    k1 = _gf128_dbl(l_block)
    k2 = _gf128_dbl(k1)

    data = tag_index.to_bytes(16, "big") + message
    state = b"\x00" * 16

    rem = len(data) % 16
    if rem == 0:
        full_end = len(data) - 16
        last_block = _xor_bytes(data[full_end:], k1)
    else:
        full_end = len(data) - rem
        padded = data[full_end:] + b"\x80" + b"\x00" * (15 - rem)
        last_block = _xor_bytes(padded, k2)

    for offset in range(0, full_end, 16):
        state = cipher.encrypt_block(_xor_bytes(state, data[offset : offset + 16]))

    return cipher.encrypt_block(_xor_bytes(state, last_block))


def _ctr_crypt(cipher: Twofish128, initial_counter: bytes, data: bytes) -> bytes:
    counter = int.from_bytes(initial_counter, "big")
    mask = (1 << 128) - 1
    out = bytearray(len(data))
    for offset in range(0, len(data), 16):
        keystream = cipher.encrypt_block(counter.to_bytes(16, "big"))
        chunk = data[offset : offset + 16]
        for idx, b in enumerate(chunk):
            out[offset + idx] = b ^ keystream[idx]
        counter = (counter + 1) & mask
    return bytes(out)


def eax_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt plaintext with Twofish-128-EAX and append the 16-byte authentication tag."""
    cipher = Twofish128(key)
    n_mac = _omac1(cipher, 0, nonce)
    h_mac = _omac1(cipher, 1, aad)
    ciphertext = _ctr_crypt(cipher, n_mac, plaintext)
    c_mac = _omac1(cipher, 2, ciphertext)
    tag = _xor_bytes(_xor_bytes(n_mac, h_mac), c_mac)
    return ciphertext + tag


def eax_decrypt(key: bytes, nonce: bytes, ciphertext_and_tag: bytes, aad: bytes = b"") -> bytes:
    """Verify the 16-byte EAX tag and decrypt Twofish-128-EAX ciphertext."""
    if len(ciphertext_and_tag) < 16:
        raise ValueError("Ciphertext is too short to contain an EAX authentication tag.")

    cipher = Twofish128(key)
    ciphertext = ciphertext_and_tag[:-16]
    tag = ciphertext_and_tag[-16:]

    n_mac = _omac1(cipher, 0, nonce)
    h_mac = _omac1(cipher, 1, aad)
    c_mac = _omac1(cipher, 2, ciphertext)
    expected_tag = _xor_bytes(_xor_bytes(n_mac, h_mac), c_mac)

    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Twofish-EAX authentication tag mismatch.")

    return _ctr_crypt(cipher, n_mac, ciphertext)

