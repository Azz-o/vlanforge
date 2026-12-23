"""Cisco Packet Tracer (.pkt / .pka / .xml) container decoder and encoder."""

from __future__ import annotations

import struct
import zlib

from vlanforge.importer.twofish import eax_decrypt, eax_encrypt

PT_TWOFISH_KEY = bytes([137] * 16)
PT_TWOFISH_IV = bytes([16] * 16)


class PktDecodeError(Exception):
    """Raised when a Packet Tracer file cannot be decoded into XML."""


def _qt_uncompress(data: bytes) -> bytes:
    if len(data) < 6:
        raise ValueError("Compressed payload too short for Qt header.")
    expected_len = struct.unpack(">I", data[:4])[0]
    raw = zlib.decompress(data[4:])
    if expected_len and len(raw) != expected_len:
        # Accept valid XML even if header differs, but reject garbage
        if b"<PACKETTRACER" not in raw[:512]:
            raise ValueError("Qt uncompressed length mismatch.")
    return raw


def _qt_compress(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + zlib.compress(raw)


def _deobfuscate_stage1(data: bytes) -> bytes:
    length = len(data)
    return bytes(data[length - 1 - i] ^ ((length - i * length) & 0xFF) for i in range(length))


def _obfuscate_stage1(data: bytes) -> bytes:
    length = len(data)
    out = bytearray(length)
    for i in range(length):
        out[length - 1 - i] = data[i] ^ ((length - i * length) & 0xFF)
    return bytes(out)


def _xor_countdown(data: bytes) -> bytes:
    length = len(data)
    return bytes(b ^ ((length - i) & 0xFF) for i, b in enumerate(data))


def _decode_modern_pkt(raw_bytes: bytes) -> bytes:
    """Decode Packet Tracer 7.x / 8.x (.pkt/.pka) using Twofish-128-EAX + Qt zlib."""
    stage1 = _deobfuscate_stage1(raw_bytes)
    stage2 = eax_decrypt(PT_TWOFISH_KEY, PT_TWOFISH_IV, stage1)
    stage3 = _xor_countdown(stage2)
    return _qt_uncompress(stage3)


def _decode_legacy_pkt(raw_bytes: bytes) -> bytes:
    """Decode legacy Packet Tracer (5.x / 6.x) XOR + Qt zlib container."""
    stage1 = _deobfuscate_stage1(raw_bytes)
    return _qt_uncompress(stage1)


def encode_pkt_v7(xml_text: str) -> bytes:
    """Encode Packet Tracer XML into a modern PT 7.x / 8.x .pkt binary container."""
    xml_bytes = xml_text.encode("utf-8")
    compressed = _qt_compress(xml_bytes)
    stage3 = _xor_countdown(compressed)
    encrypted = eax_encrypt(PT_TWOFISH_KEY, PT_TWOFISH_IV, stage3)
    return _obfuscate_stage1(encrypted)


def decode_pkt_to_xml(raw_bytes: bytes) -> str:
    """Decode a .pkt, .pka, or plain decrypted Packet Tracer .xml payload into UTF-8 XML."""
    stripped = raw_bytes.lstrip()
    if stripped.startswith(b"<") and (
        b"<PACKETTRACER" in stripped[:512] or b"<?xml" in stripped[:64]
    ):
        return raw_bytes.decode("utf-8", errors="replace")

    errors: list[str] = []
    for label, decoder in (
        ("PT 7/8 Twofish-EAX", _decode_modern_pkt),
        ("Legacy PT zlib", _decode_legacy_pkt),
    ):
        try:
            xml_bytes = decoder(raw_bytes)
            text = xml_bytes.decode("utf-8", errors="replace")
            if "<NETWORK" in text or "<PACKETTRACER" in text:
                return text
            errors.append(f"{label}: decoded payload is not Packet Tracer XML")
        except Exception as exc:
            errors.append(f"{label}: {exc}")

    detail = "; ".join(errors)
    raise PktDecodeError(
        "Unable to decode Packet Tracer file. Ensure it is an uncorrupted .pkt or "
        f"decrypted Packet Tracer .xml file ({detail})."
    )

