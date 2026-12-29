#!/usr/bin/env python3
"""HII package / IFR form parser and FFS section rebuilder.

This is the pure-Python equivalent of the extraction part of UEFIExtract
plus an IFRExtractor-style IFR reader.  It does not depend on a model or
on fixed machine addresses/GUIDs: every FFS file in every firmware volume
is decompressed (uncompressed / LZMA / EFI-standard / Tiano sections,
CRC32 and GUID-defined sections) and scanned for HII package lists
(forms + strings).  Tiano/EFI-standard sections are decompressed for
detection only; rebuilding (show patch) through them is refused
because this module does not recompress that format.

The module is deliberately read-only except for `rebuild_ffs`, which
rewrites exactly one FFS file in place (same file offset and size) after
one of its leaf sections (raw / freeform) changes.  Rebuilding updates
section sizes, LZMA compression, FFS header/file checksums, and refuses
if the recompressed file does not fit in the original file area.
"""
from __future__ import annotations

import binascii
import lzma
import struct
import uuid
from dataclasses import dataclass, field
from typing import Any

import bios_builder as bb

MAX_DECOMPRESSED = 256 << 20
MAX_SECTION_DEPTH = 8

LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
CRC32_GUID = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083"
TIANO_GUID = "a31280ad-481e-41b6-95e8-127f4c984779"

# HII package types (UEFI spec 27.3.1)
HII_PKG_GUID = 0x01
HII_PKG_FORMS = 0x02
HII_PKG_STRINGS = 0x04
HII_PKG_END = 0xDF

# IFR opcodes used by this parser (UEFI 2.11 section 33.3.8)
OP_FORM = 0x01
OP_SUBTITLE = 0x02
OP_TEXT = 0x03
OP_IMAGE = 0x04
OP_ONE_OF = 0x05
OP_CHECKBOX = 0x06
OP_NUMERIC = 0x07
OP_PASSWORD = 0x08
OP_ONE_OF_OPTION = 0x09
OP_SUPPRESS_IF = 0x0A
OP_LOCKED = 0x0B
OP_ACTION = 0x0C
OP_RESET_BUTTON = 0x0D
OP_FORM_SET = 0x0E
OP_REF = 0x0F
OP_NO_SUBMIT_IF = 0x10
OP_INCONSISTENT_IF = 0x11
OP_EQ_ID_VAL = 0x12
OP_EQ_ID_ID = 0x13
OP_EQ_ID_VAL_LIST = 0x14
OP_AND = 0x15
OP_OR = 0x16
OP_NOT = 0x17
OP_RULE = 0x18
OP_GRAY_OUT_IF = 0x19
OP_DATE = 0x1A
OP_TIME = 0x1B
OP_STRING = 0x1C
OP_REFRESH = 0x1D
OP_DISABLE_IF = 0x1E
OP_ANIMATION = 0x1F
OP_TO_LOWER = 0x20
OP_TO_UPPER = 0x21
OP_MAP = 0x22
OP_ORDERED_LIST = 0x23
OP_VARSTORE = 0x24
OP_VARSTORE_NAME_VALUE = 0x25
OP_VARSTORE_EFI = 0x26
OP_VARSTORE_DEVICE = 0x27
OP_VERSION = 0x28
OP_END = 0x29
OP_MATCH = 0x2A
OP_GET = 0x2B
OP_SET = 0x2C
OP_READ = 0x2D
OP_WRITE = 0x2E
OP_EQUAL = 0x2F
OP_NOT_EQUAL = 0x30
OP_GREATER_THAN = 0x31
OP_GREATER_EQUAL = 0x32
OP_LESS_THAN = 0x33
OP_LESS_EQUAL = 0x34
OP_BITWISE_AND = 0x35
OP_BITWISE_OR = 0x36
OP_BITWISE_NOT = 0x37
OP_SHIFT_LEFT = 0x38
OP_SHIFT_RIGHT = 0x39
OP_ADD = 0x3A
OP_SUBTRACT = 0x3B
OP_MULTIPLY = 0x3C
OP_DIVIDE = 0x3D
OP_MODULO = 0x3E
OP_RULE_REF = 0x3F
OP_QUESTION_REF1 = 0x40
OP_QUESTION_REF2 = 0x41
OP_UINT8 = 0x42
OP_UINT16 = 0x43
OP_UINT32 = 0x44
OP_UINT64 = 0x45
OP_TRUE = 0x46
OP_FALSE = 0x47
OP_TO_UINT = 0x48
OP_TO_STRING = 0x49
OP_TO_BOOLEAN = 0x4A
OP_MID = 0x4B
OP_FIND = 0x4C
OP_TOKEN = 0x4D
OP_STRING_REF1 = 0x4E
OP_STRING_REF2 = 0x4F
OP_CONDITIONAL = 0x50
OP_QUESTION_REF3 = 0x51
OP_ZERO = 0x52
OP_ONE = 0x53
OP_ONES = 0x54
OP_UNDEFINED = 0x55
OP_LENGTH = 0x56
OP_DUP = 0x57
OP_THIS = 0x58
OP_SPAN = 0x59
OP_VALUE = 0x5A
OP_DEFAULT = 0x5B
OP_DEFAULTSTORE = 0x5C
OP_FORM_MAP = 0x5D
OP_CATENATE = 0x5E
OP_GUID = 0x5F
OP_SECURITY = 0x60
OP_MODAL_TAG = 0x61
OP_REFRESH_ID = 0x62
OP_WARNING_IF = 0x63
OP_MATCH2 = 0x64

QUESTION_OPCODES = {
    OP_ONE_OF: "one_of",
    OP_CHECKBOX: "checkbox",
    OP_NUMERIC: "numeric",
    OP_PASSWORD: "password",
    OP_ACTION: "action",
    OP_DATE: "date",
    OP_TIME: "time",
    OP_STRING: "string",
    OP_ORDERED_LIST: "ordered_list",
}
CONDITION_OPCODES = {
    OP_SUPPRESS_IF: "SuppressIf",
    OP_GRAY_OUT_IF: "GrayOutIf",
    OP_DISABLE_IF: "DisableIf",
    OP_NO_SUBMIT_IF: "NoSubmitIf",
    OP_INCONSISTENT_IF: "InconsistentIf",
    OP_WARNING_IF: "WarningIf",
}
# Opcodes which produce an expression value in an IFR condition.  The
# list follows EDK2's IsExpressionOpCode(); unknown opcodes are treated
# as unparseable rather than guessed.
_EXPR_RANGES = (
    (OP_EQ_ID_VAL, OP_NOT),          # 0x12..0x17
    (OP_EQUAL, OP_SPAN),             # 0x2F..0x59
)
_EXPR_EXTRA = {
    OP_TO_LOWER, OP_TO_UPPER, OP_MAP, OP_VERSION,
    OP_MATCH, OP_GET, OP_SET, OP_CATENATE, OP_SECURITY, OP_MATCH2,
}

# Opcodes that can be legitimate children after a condition expression.
KNOWN_STATEMENT_OPS = (
    set(QUESTION_OPCODES) | {
        OP_FORM, OP_SUBTITLE, OP_TEXT, OP_IMAGE, OP_FORM_SET, OP_REF,
        OP_RESET_BUTTON, OP_ONE_OF_OPTION, OP_VARSTORE,
        OP_VARSTORE_NAME_VALUE, OP_VARSTORE_EFI, OP_VARSTORE_DEVICE,
        OP_DEFAULT, OP_DEFAULTSTORE, OP_VALUE, OP_GUID, OP_LOCKED,
        OP_MODAL_TAG, OP_REFRESH, OP_REFRESH_ID, OP_RULE, OP_ANIMATION,
        OP_FORM_MAP, OP_SECURITY,
    } | set(CONDITION_OPCODES) | {OP_END}
)


def is_expression_opcode(op: int) -> bool:
    if op in _EXPR_EXTRA:
        return True
    return any(lo <= op <= hi for lo, hi in _EXPR_RANGES)


def _u16(buf: bytes, off: int) -> int:
    if off < 0 or off + 2 > len(buf):
        raise ValueError("u16 out of bounds")
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    if off < 0 or off + 4 > len(buf):
        raise ValueError("u32 out of bounds")
    return struct.unpack_from("<I", buf, off)[0]


def _uuid(buf: bytes) -> str | None:
    if len(buf) < 16:
        return None
    try:
        return str(uuid.UUID(bytes_le=buf[:16]))
    except ValueError:
        return None


def _cstr_ascii(buf: bytes, start: int, end: int) -> tuple[str, int]:
    """Read a NUL-terminated ASCII string; return (text, next_pos)."""
    pos = start
    limit = min(end, len(buf))
    while pos < limit and buf[pos] != 0:
        pos += 1
    raw = buf[start:pos]
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        text = raw.decode("latin-1", errors="replace")
    return text, min(pos + 1, limit)


def _ucs2_string(buf: bytes, start: int, end: int) -> tuple[str, int]:
    pos = start
    limit = min(end, len(buf))
    chars = bytearray()
    while pos + 2 <= limit:
        ch = buf[pos:pos + 2]
        pos += 2
        if ch == b"\x00\x00":
            break
        chars += ch
    try:
        text = bytes(chars).decode("utf-16-le", errors="replace")
    except Exception:  # noqa: BLE001
        text = ""
    return text, pos


def _lzma_try(cand: bytes, expected: int | None) -> bytes | None:
    """One LZMA-family attempt; trailing padding is tolerated."""
    attempts = []
    try:
        attempts.append(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE))
    except Exception:
        pass
    try:
        attempts.append(lzma.LZMADecompressor(format=lzma.FORMAT_XZ))
    except Exception:
        pass
    for dict_size in (1 << 23, 1 << 24, 1 << 26):
        attempts.append(lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
                      "lc": 3, "lp": 0, "pb": 2}]))
        attempts.append(lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dict_size}]))
    for dec in attempts:
        out = b""
        try:
            # Feed in chunks so a stream that errors near the end
            # still yields its (nearly complete) output for scanning.
            chunks = []
            for i in range(0, len(cand), 65536):
                chunks.append(dec.decompress(cand[i:i + 65536],
                                             MAX_DECOMPRESSED + 1))
                if dec.eof:
                    break
            out = b"".join(chunks)
        except (lzma.LZMAError, EOFError, ValueError):
            out = b"".join(chunks) if 'chunks' in locals() else b""
            header_size = int.from_bytes(cand[5:13], "little") \
                if len(cand) >= 13 else 0
            if header_size and len(out) >= header_size * 0.9:
                return out[:header_size]
            if expected not in (None, 0) and \
                    len(out) >= expected * 0.9:
                return out[:expected]
            continue
        if not out or len(out) > MAX_DECOMPRESSED:
            continue
        if expected not in (None, 0):
            if len(out) == expected:
                return out
            continue
        # EDK2 LZMA streams often have no end marker; the .lzma
        # header carries the uncompressed size instead.  Accept when
        # the output reaches exactly that size.
        if len(cand) >= 13:
            header_size = int.from_bytes(cand[5:13], "little")
            if header_size not in (0, 0xFFFFFFFFFFFFFFFF) and \
                    len(out) == header_size:
                return out
        # Otherwise require a clean stream end, allowing FF/00
        # section padding after it.
        if dec.eof and dec.unused_data.strip(b"\xff\x00") == b"":
            return out
    return None


def _lzma_detect(payload: bytes, expected: int | None = None
                 ) -> tuple[bytes | None, bool]:
    candidates = [(payload, False)]
    if len(payload) > 17:
        candidates.append((payload[4:], True))
    # Some vendors prepend an 8-byte uncompressed-size field.
    if len(payload) > 21:
        candidates.append((payload[8:], True))
    for cand, prefix4 in candidates:
        if len(cand) < 13:
            continue
        out = _lzma_try(cand, expected)
        if out is not None:
            return out, prefix4
        # Trim FF/00 padding and retry (section-size alignment).
        trimmed = cand.rstrip(b"\xff\x00")
        if trimmed and trimmed != cand:
            out = _lzma_try(trimmed, expected)
            if out is not None:
                return out, prefix4
    return None, False


# ------------------------------------------------- EFI/Tiano decompression
# Pure-Python port of the UEFI specification compression algorithm
# (EDK2 BaseUefiDecompressLib semantics): LZ77 + Huffman, 8-byte
# header (compressed size, original size), MSB-first bit stream.
# Version 1 = EFI standard (position-code width 4), version 2 =
# Tiano (width 5).  Canonical Huffman codes are assigned by
# (code length, symbol), matching MakeTable in the reference.

_EFI_NC = 510          # char/length symbols
_EFI_NT = 19           # extra-set symbols
_EFI_MAXNP = 31        # position symbols
_EFI_THRESHOLD = 3


class _BitReader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0          # byte position
        self.bitbuf = 0       # pending bits, MSB-first in low bits
        self.bitcnt = 0

    def getbits(self, n: int) -> int:
        while self.bitcnt < n:
            byte = self.data[self.pos] if self.pos < len(self.data) else 0
            self.pos += 1
            self.bitbuf = (self.bitbuf << 8) | byte
            self.bitcnt += 8
        self.bitcnt -= n
        value = (self.bitbuf >> self.bitcnt) & ((1 << n) - 1) if n else 0
        self.bitbuf &= (1 << self.bitcnt) - 1
        return value

    def peek(self, n: int) -> int:
        while self.bitcnt < n:
            byte = self.data[self.pos] if self.pos < len(self.data) else 0
            self.pos += 1
            self.bitbuf = (self.bitbuf << 8) | byte
            self.bitcnt += 8
        return (self.bitbuf >> (self.bitcnt - n)) & ((1 << n) - 1)


class _Huffman:
    """Canonical Huffman table; single-symbol tables consume no bits."""

    def __init__(self, lengths: list[int], single: int | None = None):
        self.single = single
        self.lengths = lengths
        self.map: dict[tuple[int, int], int] = {}
        self.max_len = 0
        if single is None:
            code = 0
            for length in range(1, 17):
                for sym, ln in enumerate(lengths):
                    if ln == length:
                        self.map[(length, code)] = sym
                        code += 1
                code <<= 1
            self.max_len = max(lengths, default=0)

    def decode(self, br: _BitReader) -> int:
        if self.single is not None:
            return self.single
        code = 0
        for length in range(1, self.max_len + 1):
            code = (code << 1) | br.getbits(1)
            sym = self.map.get((length, code))
            if sym is not None:
                return sym
        raise ValueError("Huffmanコードが不正")


def _efi_read_pt_len(br: _BitReader, nn: int, nbit: int,
                     special: int) -> _Huffman:
    number = br.getbits(nbit)
    if number == 0:
        return _Huffman([0] * nn, single=br.getbits(nbit))
    lengths = [0] * nn
    index = 0
    while index < number and index < nn:
        char_c = br.peek(3)
        if char_c == 7:
            # 3 bits of 1, then count further 1 bits.
            br.getbits(3)
            while br.getbits(1):
                char_c += 1
                if char_c > 16:
                    raise ValueError("コード長が16を超える")
        else:
            br.getbits(3)
        if char_c > 16:
            raise ValueError("コード長が16を超える")
        lengths[index] = char_c
        index += 1
        if index == special:
            zeros = br.getbits(2)
            for _ in range(zeros):
                if index < nn:
                    lengths[index] = 0
                    index += 1
    return _Huffman(lengths)


def _efi_read_c_len(br: _BitReader, pt: _Huffman) -> _Huffman:
    number = br.getbits(9)
    if number == 0:
        return _Huffman([0] * _EFI_NC, single=br.getbits(9))
    lengths = [0] * _EFI_NC
    index = 0
    while index < number and index < _EFI_NC:
        char_c = pt.decode(br)
        if char_c <= 2:
            zeros = (1 if char_c == 0 else
                     br.getbits(4) + 3 if char_c == 1 else
                     br.getbits(9) + 20)
            for _ in range(zeros):
                if index < _EFI_NC:
                    lengths[index] = 0
                    index += 1
        else:
            if char_c - 2 > 16:
                raise ValueError("コード長が16を超える")
            lengths[index] = char_c - 2
            index += 1
    return _Huffman(lengths)


def efi_decompress(data: bytes, version: int = 2,
                   expected: int | None = None) -> bytes | None:
    """Decompress EFI-standard (version=1) or Tiano (version=2) data.

    `data` includes the 8-byte header.  Returns None on any
    inconsistency instead of guessing.
    """
    if len(data) < 8 or version not in (1, 2):
        return None
    comp_size, orig_size = struct.unpack_from("<II", data, 0)
    if orig_size == 0 or orig_size > MAX_DECOMPRESSED:
        return None
    if expected not in (None, 0) and orig_size != expected:
        return None
    if comp_size > len(data) - 8:
        return None
    pbit = 4 if version == 1 else 5
    br = _BitReader(data[8:8 + comp_size])
    out = bytearray()
    try:
        while len(out) < orig_size:
            block_size = br.getbits(16)
            if block_size == 0:
                return None
            pt = _efi_read_pt_len(br, _EFI_NT, 5, 3)
            c_table = _efi_read_c_len(br, pt)
            p_table = _efi_read_pt_len(br, _EFI_MAXNP, pbit, -1)
            for _ in range(block_size):
                if len(out) >= orig_size:
                    break
                sym = c_table.decode(br)
                if sym < 256:
                    out.append(sym)
                else:
                    length = sym - (256 - _EFI_THRESHOLD)
                    pos_sym = p_table.decode(br)
                    if pos_sym > 1:
                        distance = (1 << (pos_sym - 1)) + \
                            br.getbits(pos_sym - 1) + 1
                    else:
                        distance = pos_sym + 1
                    start = len(out) - distance
                    if start < 0:
                        return None
                    for i in range(length):
                        out.append(out[start + i])
                        if len(out) >= orig_size:
                            break
    except (ValueError, IndexError):
        return None
    return bytes(out) if len(out) == orig_size else None



# ------------------------------------------------- EFI/Tiano compression
# Encoder for the format above: greedy+lazy LZ77 (hash chains) and
# canonical Huffman with length-limited codes.  Validated by
# round-tripping through efi_decompress; callers must verify the
# result fits the original section before using it.

import heapq as _heapq


class _BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.buf = 0
        self.cnt = 0

    def put(self, val: int, n: int) -> None:
        self.buf = (self.buf << n) | val
        self.cnt += n
        while self.cnt >= 8:
            self.cnt -= 8
            self.out.append((self.buf >> self.cnt) & 0xFF)
        self.buf &= (1 << self.cnt) - 1

    def finish(self) -> bytes:
        if self.cnt:
            self.out.append((self.buf << (8 - self.cnt)) & 0xFF)
        return bytes(self.out)


def _huff_lengths(freq: list[int], maxlen: int = 16) -> list[int]:
    syms = [s for s, f in enumerate(freq) if f]
    lengths = [0] * len(freq)
    if not syms:
        return lengths
    if len(syms) == 1:
        lengths[syms[0]] = 1
        return lengths
    heap = [[freq[s], s, [s]] for s in syms]
    _heapq.heapify(heap)
    depth = {s: 0 for s in syms}
    while len(heap) > 1:
        a = _heapq.heappop(heap)
        b = _heapq.heappop(heap)
        for s in a[2] + b[2]:
            depth[s] += 1
        _heapq.heappush(heap, [a[0] + b[0], min(a[1], b[1]), a[2] + b[2]])
    for s in syms:
        lengths[s] = min(depth[s], maxlen)
    while sum(2.0 ** -l for l in lengths if l) > 1.0:
        cand = max((s for s in syms if lengths[s] < maxlen),
                   key=lambda s: (lengths[s], -freq[s]))
        lengths[cand] += 1
    return lengths


def _huff_codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    out: dict[int, tuple[int, int]] = {}
    code = 0
    for ln in range(1, 17):
        for s, l in enumerate(lengths):
            if l == ln:
                out[s] = (code, ln)
                code += 1
        code <<= 1
    return out


def _write_pt_len(bw: _BitWriter, lengths: list[int], nbit: int,
                  special: int) -> None:
    nz = [i for i, l in enumerate(lengths) if l]
    if len(nz) <= 1:
        bw.put(0, nbit)
        bw.put(nz[0] if nz else 0, nbit)
        return
    number = nz[-1] + 1
    bw.put(number, nbit)
    i = 0
    while i < number:
        l = lengths[i]
        if l < 7:
            bw.put(l, 3)
        else:
            bw.put(7, 3)
            for _ in range(l - 7):
                bw.put(1, 1)
            bw.put(0, 1)
        i += 1
        if i == special:
            zeros = 0
            while i + zeros < number and lengths[i + zeros] == 0 \
                    and zeros < 3:
                zeros += 1
            bw.put(zeros, 2)
            i += zeros


def _c_len_sequence(lengths: list[int]) -> list[tuple[int, int, int]]:
    seq: list[tuple[int, int, int]] = []
    i = 0
    while i < len(lengths):
        if lengths[i] == 0:
            j = i
            while j < len(lengths) and lengths[j] == 0:
                j += 1
            run = j - i
            while run > 0:
                if run >= 20:
                    take = min(run, 20 + 511)
                    seq.append((2, take - 20, 9))
                    run -= take
                elif run >= 3:
                    take = min(run, 3 + 15)
                    seq.append((1, take - 3, 4))
                    run -= take
                else:
                    seq.append((0, 0, 0))
                    run -= 1
            i = j
        else:
            seq.append((lengths[i] + 2, 0, 0))
            i += 1
    return seq


def _efi_tokens(data: bytes) -> list[tuple[int, int]]:
    toks: list[tuple[int, int]] = []
    table: dict[bytes, list[int]] = {}
    n = len(data)

    def find(i: int) -> tuple[int, int]:
        best_len = 0
        best_dist = 0
        if i + 3 > n:
            return 0, 0
        for cand in reversed(table.get(data[i:i + 3], [])[-16:]):
            dist = i - cand
            if dist > 1 << 22:
                continue
            maxlen = min(256, n - i)
            lo, hi = 3, maxlen
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if data[cand:cand + mid] == data[i:i + mid]:
                    lo = mid
                else:
                    hi = mid - 1
            if lo > best_len:
                best_len, best_dist = lo, dist
                if lo >= 256:
                    break
        return best_len, best_dist

    def insert(i: int) -> None:
        if i + 3 <= n:
            table.setdefault(data[i:i + 3], []).append(i)

    i = 0
    while i < n:
        length, dist = find(i)
        if length >= 3 and i + 1 < n:
            insert(i)
            l2, _d2 = find(i + 1)
            if l2 > length + 1:
                toks.append((data[i], 0))
                i += 1
                continue
        if length >= 3:
            toks.append((256 + length - 3, dist))
            for j in range(i, i + length):
                insert(j)
            i += length
        else:
            toks.append((data[i], 0))
            insert(i)
            i += 1
    return toks


def _pos_sym(dist: int) -> tuple[int, int, int]:
    if dist <= 2:
        return dist - 1, 0, 0
    s = (dist - 1).bit_length()
    return s, dist - 1 - (1 << (s - 1)), s - 1


def efi_compress(data: bytes, version: int = 2) -> bytes:
    """Compress with EFI-standard (1) or Tiano (2) format."""
    pbit = 4 if version == 1 else 5
    toks = _efi_tokens(data)
    bw = _BitWriter()
    for start in range(0, len(toks), 65535):
        block = toks[start:start + 65535]
        bw.put(len(block), 16)
        cfreq = [0] * _EFI_NC
        pfreq = [0] * _EFI_MAXNP
        for sym, dist in block:
            cfreq[sym] += 1
            if dist:
                pfreq[_pos_sym(dist)[0]] += 1
        clen = _huff_lengths(cfreq)
        plen = _huff_lengths(pfreq)
        seq = _c_len_sequence(clen)
        ptfreq = [0] * _EFI_NT
        for s, _e, _nb in seq:
            ptfreq[s] += 1
        ptlen = _huff_lengths(ptfreq)
        _write_pt_len(bw, ptlen, 5, 3)
        nz = [i for i, l in enumerate(clen) if l]
        if len(nz) <= 1:
            bw.put(0, 9)
            bw.put(nz[0] if nz else 0, 9)
        else:
            idx = 0
            last = 0
            for s, extra, _nb in seq:
                idx += (1 if s == 0 else 3 + extra if s == 1
                        else 20 + extra if s == 2 else 1)
                if s > 2:
                    last = idx
            bw.put(last, 9)
            ptcodes = _huff_codes(ptlen)
            pt_single = sum(1 for l in ptlen if l) <= 1
            idx = 0
            for s, extra, nb in seq:
                if idx >= last:
                    break
                if not pt_single:
                    code, ln = ptcodes[s]
                    bw.put(code, ln)
                if nb:
                    bw.put(extra, nb)
                idx += (1 if s == 0 else 3 + extra if s == 1
                        else 20 + extra if s == 2 else 1)
        _write_pt_len(bw, plen, pbit, -1)
        ccodes = _huff_codes(clen)
        pcodes = _huff_codes(plen)
        c_single = sum(1 for l in clen if l) <= 1
        p_single = sum(1 for l in plen if l) <= 1
        for sym, dist in block:
            if not c_single:
                code, ln = ccodes[sym]
                bw.put(code, ln)
            if dist:
                s, extra, nb = _pos_sym(dist)
                if not p_single:
                    code, ln = pcodes[s]
                    bw.put(code, ln)
                if nb:
                    bw.put(extra, nb)
    body = bw.finish()
    return struct.pack("<II", len(body), len(data)) + body



# --------------------------------------------------------------- sections

@dataclass
class SectionNode:
    """One section; offsets/sizes are relative to its containing buffer."""
    stype: int
    data: bytes
    offset: int
    size: int
    header_len: int
    children: list["SectionNode"] = field(default_factory=list)
    inner: bytes | None = None
    pad: bytes = b""
    leaf_kind: str | None = None
    payload_rel: int = 0
    patchable: bool = False
    comp_type: int | None = None
    uncomp_len: int | None = None
    lzma_prefix4: bool = False
    guid: str | None = None
    data_offset: int | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def end(self) -> int:
        return self.offset + self.size

    def payload(self) -> bytes | None:
        if self.leaf_kind is None:
            return None
        start = self.offset + self.payload_rel
        if start < self.offset or self.offset + self.size > len(self.data):
            return None
        return self.data[start:self.offset + self.size]

    def raw(self) -> bytes:
        return self.data[self.offset:self.offset + self.size]

    def all_children(self) -> list["SectionNode"]:
        out: list[SectionNode] = []
        for child in self.children:
            out.append(child)
            out.extend(child.all_children())
        return out


def parse_sections(buf: bytes, start: int = 0, end: int | None = None,
                   depth: int = 0,
                   warnings: list[str] | None = None) -> list[SectionNode]:
    """Parse a UEFI section stream recursively (pure-Python equivalent)."""
    if end is None:
        end = len(buf)
    if warnings is None:
        warnings = []
    if depth > MAX_SECTION_DEPTH:
        warnings.append("セクションの入れ子が深すぎるため打ち切った")
        return []
    nodes: list[SectionNode] = []
    pos = start
    while pos + 4 <= end:
        if buf[pos:end].strip(b"\xff\x00") == b"":
            break
        size24 = int.from_bytes(buf[pos:pos + 3], "little")
        stype = buf[pos + 3]
        hdr = 4
        if size24 == 0xFFFFFF:
            if pos + 8 > end:
                warnings.append(f"拡張セクションヘッダが途中で切れている @0x{pos:x}")
                break
            size = _u32(buf, pos + 4)
            hdr = 8
        else:
            size = size24
        if size < hdr or pos + size > end:
            warnings.append(
                f"セクション構造が不正 type=0x{stype:02x} size=0x{size:x} "
                f"@0x{pos:x}")
            break
        aligned = (size + 3) & ~3
        pad_len = max(0, min(aligned, end - pos) - size)
        node = SectionNode(
            stype=stype, data=buf, offset=pos, size=size, header_len=hdr,
            pad=bytes(buf[pos + size:pos + size + pad_len]))
        try:
            _parse_section_body(node, buf, pos, size, hdr, depth, warnings)
        except (ValueError, struct.error) as e:
            node.warnings.append(f"セクション解析失敗: {e}")
            warnings.append(f"セクション解析失敗 @0x{pos:x}: {e}")
        nodes.append(node)
        advance = aligned
        if advance <= 0:
            break
        pos += advance
    return nodes


def _parse_section_body(node: SectionNode, buf: bytes, pos: int, size: int,
                        hdr: int, depth: int,
                        warnings: list[str]) -> None:
    stype = node.stype
    end = pos + size
    if stype == 0x01:  # compression
        if size < hdr + 5:
            node.warnings.append("圧縮セクションが短すぎる")
            return
        unc_len = _u32(buf, pos + hdr)
        ctype = buf[pos + hdr + 4]
        payload_start = pos + hdr + 5
        node.uncomp_len = unc_len
        node.comp_type = ctype
        if ctype == 0:
            node.children = parse_sections(buf, payload_start, end, depth + 1,
                                           warnings)
        elif ctype == 2:
            comp = bytes(buf[payload_start:end])
            out, prefix4 = _lzma_detect(comp, unc_len)
            if out is None:
                node.warnings.append("LZMA圧縮セクションを展開できない")
                warnings.append(
                    f"LZMA展開失敗 @0x{pos:x} size=0x{size:x} "
                    f"head={comp[:16].hex()}")
                return
            node.inner = out
            node.lzma_prefix4 = prefix4
            node.children = parse_sections(out, 0, len(out), depth + 1,
                                           warnings)
        elif ctype == 1:
            comp = bytes(buf[payload_start:end])
            out = efi_decompress(comp, version=1, expected=unc_len)
            if out is None:
                node.warnings.append("EFI標準圧縮セクションを展開できない")
                warnings.append(f"EFI標準圧縮展開失敗 @0x{pos:x}")
                return
            node.inner = out
            node.children = parse_sections(out, 0, len(out), depth + 1,
                                           warnings)
        else:
            msg = f"未対応の圧縮種別 {ctype} @0x{pos:x}"
            node.warnings.append(msg)
            warnings.append(msg)
        return
    if stype == 0x02:  # GUID-defined
        if size < hdr + 20:
            node.warnings.append("GUID定義セクションが短すぎる")
            return
        guid = _uuid(bytes(buf[pos + hdr:pos + hdr + 16]))
        data_off = _u16(buf, pos + hdr + 16)
        attrs = _u16(buf, pos + hdr + 18)
        node.guid = guid
        node.data_offset = data_off
        if data_off < hdr + 20 or data_off > size:
            node.warnings.append(f"GUID定義セクションのDataOffset異常 {data_off:#x}")
            warnings.append(f"DataOffset異常 @0x{pos:x}")
            return
        payload_start = pos + data_off
        if guid == LZMA_GUID:
            comp = bytes(buf[payload_start:end])
            out, prefix4 = _lzma_detect(comp, None)
            if out is None:
                node.warnings.append("LZMAセクションを展開できない")
                warnings.append(
                    f"LZMA展開失敗 @0x{pos:x} size=0x{size:x} "
                    f"head={comp[:16].hex()}")
                return
            node.inner = out
            node.lzma_prefix4 = prefix4
            node.payload_rel = data_off
            node.children = parse_sections(out, 0, len(out), depth + 1,
                                           warnings)
        elif guid == TIANO_GUID:
            comp = bytes(buf[payload_start:end])
            out = efi_decompress(comp, version=2)
            if out is None:
                node.warnings.append("Tiano圧縮セクションを展開できない")
                warnings.append(f"Tiano展開失敗 @0x{pos:x}")
                return
            node.inner = out
            node.payload_rel = data_off
            node.children = parse_sections(out, 0, len(out), depth + 1,
                                           warnings)
        elif guid == CRC32_GUID:
            crc_ok = True
            if payload_start >= pos + 4:
                stored = _u32(buf, payload_start - 4)
                actual = binascii.crc32(buf[payload_start:end]) & 0xFFFFFFFF
                crc_ok = stored == actual
            if not crc_ok:
                node.warnings.append("CRC32セクションのチェックサム不一致")
            node.payload_rel = data_off
            node.children = parse_sections(buf, payload_start, end,
                                           depth + 1, warnings)
        elif attrs & 0x0001:
            msg = f"未対応のGUID定義セクション {guid} @0x{pos:x}"
            node.warnings.append(msg)
            warnings.append(msg)
        else:
            # Unknown GUID-defined wrapper without processing flag: its
            # payload may still be a section stream.  Preserve the header
            # so a nested raw/freeform edit can be re-wrapped exactly.
            node.payload_rel = data_off
            sub_warn: list[str] = []
            children = parse_sections(buf, payload_start, end, depth + 1,
                                      sub_warn)
            if children:
                node.children = children
            else:
                node.payload_rel = 0
        return
    # Leaves
    if stype == 0x19:
        node.leaf_kind, node.payload_rel, node.patchable = "raw", hdr, True
    elif stype == 0x18:
        node.leaf_kind, node.payload_rel, node.patchable = (
            "freeform", hdr + 16, True)
    elif stype == 0x15:
        node.leaf_kind, node.payload_rel = "ui", hdr
    elif stype == 0x10:
        node.leaf_kind, node.payload_rel, node.patchable = "pe32", hdr, True
    elif stype == 0x12:
        node.leaf_kind, node.payload_rel = "te", hdr
    elif stype == 0x17:
        node.leaf_kind, node.payload_rel, node.patchable = "fv_image", hdr, True
    else:
        node.leaf_kind, node.payload_rel = "other", hdr
    if node.payload_rel > size:
        node.payload_rel = size


# ------------------------------------------------------- HII/IFR structures

@dataclass
class PackageRef:
    offset: int          # absolute offset in the leaf payload
    length: int
    type: int


@dataclass
class HiiPackageList:
    leaf: SectionNode | None
    blob: bytes
    list_offset: int
    list_length: int
    guid: str | None
    packages: list[PackageRef] = field(default_factory=list)
    patchable: bool = False
    standalone: bool = False

    @property
    def strings_maps(self) -> dict[str, dict[int, str]]:
        return {}


@dataclass
class IfrNode:
    opcode: int
    offset: int
    length: int
    scope: bool
    data: bytes
    children: list["IfrNode"] = field(default_factory=list)
    scope_end: int = 0

    @property
    def end(self) -> int:
        return self.offset + self.length

    @property
    def span_end(self) -> int:
        return self.scope_end if self.scope and self.scope_end else self.end

    @property
    def raw(self) -> bytes:
        return self.data[self.offset:self.offset + self.length]

    def body(self) -> bytes:
        """Bytes after the two-byte opcode header."""
        return self.raw[2:]


@dataclass
class VarStoreDef:
    varstore_id: int
    kind: str            # buffer | efi | name_value | device
    guid: str | None
    size: int | None
    name: str | None
    node: IfrNode | None = None


@dataclass
class RawOption:
    value: Any
    label_id: int
    flags: int = 0
    type: int = 0
    default: bool = False
    default_mfg: bool = False


@dataclass
class RawCondition:
    kind: str
    node: IfrNode
    expr_nodes: list[IfrNode]
    expr_start: int
    expr_end: int
    error: str = ""


@dataclass
class RawQuestion:
    node: IfrNode
    qtype: str
    prompt_id: int
    help_id: int
    question_id: int | None
    varstore_id: int | None
    varstore_info: int | None
    qflags: int
    form_id: int | None
    form_title_id: int | None
    form_reachable: bool
    conditions: list[RawCondition]
    options: list[RawOption] = field(default_factory=list)
    min_value: int | None = None
    max_value: int | None = None
    step_value: int | None = None
    default_value: Any = None
    width: int | None = None
    varstore: VarStoreDef | None = None
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class FormDef:
    form_id: int
    title_id: int
    node: IfrNode
    reachable: bool = False


@dataclass
class FormSetDef:
    guid: str | None
    title_id: int
    help_id: int
    node: IfrNode
    varstores: dict[int, VarStoreDef] = field(default_factory=dict)
    forms: list[FormDef] = field(default_factory=list)
    questions: list[RawQuestion] = field(default_factory=list)
    refs: list[tuple[int | None, str | None]] = field(default_factory=list)


@dataclass
class FormSetDoc:
    ffs: "FfsFile"
    package_list: HiiPackageList
    package: PackageRef
    forms_data: bytes
    forms_abs_offset: int      # offset of forms_data inside leaf blob
    strings: dict[str, dict[int, str]]
    formsets: list[FormSetDef] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    root: IfrNode | None = None
    # Nested-FV container: outer FFS file + fv_image leaf whose
    # payload is the inner FV image this module lives in.
    container_ffs: "FfsFile | None" = None
    container_leaf: SectionNode | None = None
    container_image: bytes | None = None


@dataclass
class FfsFile:
    offset: int
    size: int
    header_size: int
    guid: str
    ftype: int
    attrs: int
    state_raw: int
    sections: list[SectionNode] = field(default_factory=list)
    ui_name: str = ""

    @property
    def end(self) -> int:
        return self.offset + self.size

    def leaves(self) -> list[SectionNode]:
        out: list[SectionNode] = []
        stack = list(self.sections)
        while stack:
            node = stack.pop()
            if node.leaf_kind is not None:
                out.append(node)
            else:
                stack.extend(node.children)
        return out


@dataclass
class HiiScan:
    image: bytes
    files: list[FfsFile] = field(default_factory=list)
    docs: list[FormSetDoc] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# ------------------------------------------------------------ HII strings

def parse_hii_string_package(pkg: bytes) -> tuple[str, dict[int, str]]:
    """Parse one HII string package (starting at its 4-byte header)."""
    warnings: list[str] = []
    if len(pkg) < 0x30:
        return "", {}
    hdr_size = _u32(pkg, 4)
    sio = _u32(pkg, 8)
    lang_start = 46
    # Language is a NUL-terminated ASCII string; HdrSize normally ends
    # right after its NUL (and includes the 4-byte package header).
    lang_end = len(pkg)
    probe = min(lang_end, max(lang_start + 64, hdr_size))
    pos = lang_start
    while pos < probe and pkg[pos] != 0:
        pos += 1
    language = pkg[lang_start:pos].decode("ascii", errors="replace")
    if not language:
        language = "und"
    if sio < 12 or sio >= len(pkg):
        sio = hdr_size if 12 <= hdr_size < len(pkg) else 52
    strings: dict[int, str] = {0: ""}
    sid = 1
    p = sio
    n = len(pkg)

    def read_scsu(off: int) -> tuple[str, int]:
        end = off
        while end < n and pkg[end] != 0:
            end += 1
        text = pkg[off:end].decode("utf-8", errors="replace")
        return text, min(end + 1, n)

    def read_ucs2(off: int) -> tuple[str, int]:
        e = off
        while e + 2 <= n and pkg[e:e + 2] != b"\x00\x00":
            e += 2
        text = pkg[off:e].decode("utf-16-le", errors="replace")
        return text, min(e + 2, n)

    while p < n:
        bstart = p
        typ = pkg[p]
        p += 1
        if typ == 0x00:
            break
        if typ == 0x10:
            text, p = read_scsu(p)
            strings[sid] = text
            sid += 1
        elif typ == 0x11:
            p += 1
            if p > n:
                break
            text, p = read_scsu(p)
            strings[sid] = text
            sid += 1
        elif typ == 0x12:
            if p + 2 > n:
                break
            cnt = _u16(pkg, p)
            p += 2
            for _ in range(cnt):
                text, p = read_scsu(p)
                strings[sid] = text
                sid += 1
        elif typ == 0x13:
            if p + 3 > n:
                break
            p += 1
            cnt = _u16(pkg, p)
            p += 2
            for _ in range(cnt):
                text, p = read_scsu(p)
                strings[sid] = text
                sid += 1
        elif typ == 0x14:
            text, p = read_ucs2(p)
            strings[sid] = text
            sid += 1
        elif typ == 0x15:
            p += 1
            if p > n:
                break
            text, p = read_ucs2(p)
            strings[sid] = text
            sid += 1
        elif typ == 0x16:
            if p + 2 > n:
                break
            cnt = _u16(pkg, p)
            p += 2
            for _ in range(cnt):
                text, p = read_ucs2(p)
                strings[sid] = text
                sid += 1
        elif typ == 0x17:
            if p + 3 > n:
                break
            p += 1
            cnt = _u16(pkg, p)
            p += 2
            for _ in range(cnt):
                text, p = read_ucs2(p)
                strings[sid] = text
                sid += 1
        elif typ == 0x20:  # duplicate
            if p + 2 > n:
                break
            target = _u16(pkg, p)
            p += 2
            strings[sid] = strings.get(target, "")
            sid += 1
        elif typ == 0x21:  # skip2
            if p + 2 > n:
                break
            sid += _u16(pkg, p)
            p += 2
        elif typ == 0x22:  # skip1
            if p + 1 > n:
                break
            sid += pkg[p]
            p += 1
        elif typ in (0x30, 0x31, 0x32):  # extended blocks
            p += 1  # BlockType2
            if p > n:
                break
            if typ == 0x30:
                if p + 1 > n:
                    break
                length = pkg[p]
            elif typ == 0x31:
                if p + 2 > n:
                    break
                length = _u16(pkg, p)
            else:
                if p + 4 > n:
                    break
                length = _u32(pkg, p)
            if length < 3 or bstart + length > n:
                warnings.append(f"文字列ブロックの長さが不正 type=0x{typ:02x}")
                break
            p = bstart + length
        else:
            warnings.append(f"未対応の文字列ブロック 0x{typ:02x}")
            break
    return language, strings


# ------------------------------------------------------------- IFR parser

def parse_ifr_tree(data: bytes) -> tuple[IfrNode, list[str]]:
    """Build an opcode tree from one forms package payload."""
    root = IfrNode(0, 0, 0, False, data, scope_end=len(data))
    errors: list[str] = []
    stack: list[IfrNode] = [root]
    pos = 0
    n = len(data)
    while pos < n:
        if data[pos:].strip(b"\x00\xff") == b"":
            break  # package padding after the final End
        if pos + 2 > n:
            errors.append(f"IFR opcodeヘッダが途中で切れている @0x{pos:x}")
            break
        op = data[pos]
        len_raw = data[pos + 1]
        length = len_raw & 0x7F
        scope = bool(len_raw & 0x80)
        if length < 2 or pos + length > n:
            errors.append(
                f"IFR opcode長が不正 op=0x{op:02x} len={length} @0x{pos:x}")
            break
        if op == OP_END:
            if len(stack) > 1:
                node = stack.pop()
                node.scope_end = pos + length
            else:
                errors.append(f"対応しないEnd @0x{pos:x}")
            pos += length
            continue
        node = IfrNode(op, pos, length, scope, data)
        stack[-1].children.append(node)
        if scope:
            stack.append(node)
        pos += length
    if len(stack) > 1:
        errors.append(f"閉じられていないスコープ {len(stack) - 1}件")
        for node in stack[1:]:
            node.scope_end = n
    return root, errors


def decode_type_value(buf: bytes, type_pos: int, end: int) -> tuple[Any, int]:
    """Decode EFI_IFR_TYPE_VALUE from `buf[type_pos:end]`; return value,len."""
    if type_pos >= end:
        raise ValueError("type value missing")
    typ = buf[type_pos]
    p = type_pos + 1
    if typ == 0x00:
        val = buf[p] if p + 1 <= end else 0
        return val, p + 1
    if typ == 0x01:
        return _u16(buf, p), p + 2
    if typ == 0x02:
        return _u32(buf, p), p + 4
    if typ == 0x03:
        if p + 8 > end:
            raise ValueError("u64 out of bounds")
        return struct.unpack_from("<Q", buf, p)[0], p + 8
    if typ == 0x04:
        return (buf[p] != 0) if p + 1 <= end else False, p + 1
    if typ == 0x05:  # time: 3 bytes
        if p + 3 > end:
            raise ValueError("time out of bounds")
        return (buf[p], buf[p + 1], buf[p + 2]), p + 3
    if typ == 0x06:  # date: year u16, month, day
        if p + 4 > end:
            raise ValueError("date out of bounds")
        return (_u16(buf, p), buf[p + 2], buf[p + 3]), p + 4
    if typ in (0x07, 0x0A):  # string/action: u16
        return _u16(buf, p), p + 2
    if typ == 0x08:  # other
        return None, p
    if typ == 0x09:  # undefined
        return None, p
    if typ == 0x0B:  # buffer consumes rest
        return bytes(buf[p:end]), end
    if typ == 0x0C:  # HII ref
        return bytes(buf[p:end]), end
    return None, end


def _parse_varstore(node: IfrNode) -> VarStoreDef | None:
    raw = node.raw
    try:
        if node.opcode == OP_VARSTORE:
            if len(raw) < 22:
                return None
            guid = _uuid(raw[2:18])
            vsid = _u16(raw, 18)
            size = _u16(raw, 20)
            name, _ = _cstr_ascii(raw, 22, len(raw))
            return VarStoreDef(vsid, "buffer", guid, size, name or None, node)
        if node.opcode == OP_VARSTORE_NAME_VALUE:
            if len(raw) < 20:
                return None
            vsid = _u16(raw, 2)
            guid = _uuid(raw[4:20])
            return VarStoreDef(vsid, "name_value", guid, None, None, node)
        if node.opcode == OP_VARSTORE_EFI:
            if len(raw) < 24:
                return None
            vsid = _u16(raw, 2)
            guid = _uuid(raw[4:20])
            size = _u16(raw, 24) if len(raw) >= 26 else None
            name = ""
            if len(raw) >= 26:
                name, _ = _cstr_ascii(raw, 26, len(raw))
            return VarStoreDef(vsid, "efi", guid, size, name or None, node)
        if node.opcode == OP_VARSTORE_DEVICE:
            dp = _u16(raw, 2) if len(raw) >= 4 else None
            return VarStoreDef(0, "device", None, None,
                               str(dp) if dp is not None else None, node)
    except (ValueError, struct.error):
        return None
    return None


def _question_header(raw: bytes) -> dict[str, int]:
    if len(raw) < 13:
        raise ValueError("question headerが短い")
    return {
        "prompt_id": _u16(raw, 2),
        "help_id": _u16(raw, 4),
        "question_id": _u16(raw, 6),
        "varstore_id": _u16(raw, 8),
        "varstore_info": _u16(raw, 10),
        "qflags": raw[12],
    }


def _collect_descendants(node: IfrNode, opcode: int,
                         stop_at_questions: bool = False,
                         descend_forms: bool = False) -> list[IfrNode]:
    out: list[IfrNode] = []
    for child in node.children:
        if child.opcode == opcode:
            out.append(child)
        if stop_at_questions and child.opcode in QUESTION_OPCODES:
            continue
        if descend_forms or child.opcode not in (OP_FORM_SET, OP_FORM):
            out.extend(_collect_descendants(
                child, opcode, stop_at_questions, descend_forms))
    return out


def _parse_condition(node: IfrNode) -> RawCondition:
    kind = CONDITION_OPCODES.get(node.opcode, f"Opcode0x{node.opcode:02x}")
    expr_nodes: list[IfrNode] = []
    err = ""
    if not node.scope:
        err = "条件opcodeにスコープビットがない"
    children = node.children
    idx = 0
    while idx < len(children) and is_expression_opcode(children[idx].opcode):
        expr_nodes.append(children[idx])
        idx += 1
    unknown_children: list[int] = []
    for child in children[idx:]:
        if child.opcode not in KNOWN_STATEMENT_OPS \
                and not is_expression_opcode(child.opcode):
            unknown_children.append(child.opcode)
    if unknown_children:
        err = (f"条件内に未対応/不明なopcode 0x{unknown_children[0]:02x}"
               "のため解析できない")
    elif not expr_nodes:
        err = err or "条件式がない"
    # Anything after the leading expression must be a known statement or
    # a nested condition; unknown opcodes mean the condition cannot be
    # interpreted reliably.
    if expr_nodes:
        start = expr_nodes[0].offset
        end = max(n.span_end for n in expr_nodes)
    else:
        start = end = node.offset + node.length
    return RawCondition(kind=kind, node=node, expr_nodes=expr_nodes,
                        expr_start=start, expr_end=end, error=err)


def _parse_question(node: IfrNode, qtype: str,
                    form: FormDef | None,
                    conditions: list[RawCondition],
                    varstores: dict[int, VarStoreDef]
                    ) -> RawQuestion:
    raw = node.raw
    if qtype == "text":
        prompt = _u16(raw, 2) if len(raw) >= 4 else 0
        help_id = _u16(raw, 4) if len(raw) >= 6 else 0
        return RawQuestion(
            node=node, qtype="text", prompt_id=prompt, help_id=help_id,
            question_id=None, varstore_id=None, varstore_info=None, qflags=0,
            form_id=form.form_id if form else None,
            form_title_id=form.title_id if form else None,
            form_reachable=form.reachable if form else True,
            conditions=list(conditions))
    hdr = _question_header(raw)
    q = RawQuestion(
        node=node, qtype=qtype, prompt_id=hdr["prompt_id"],
        help_id=hdr["help_id"], question_id=hdr["question_id"],
        varstore_id=hdr["varstore_id"], varstore_info=hdr["varstore_info"],
        qflags=hdr["qflags"],
        form_id=form.form_id if form else None,
        form_title_id=form.title_id if form else None,
        form_reachable=form.reachable if form else True,
        conditions=list(conditions))
    vs = varstores.get(hdr["varstore_id"]) if hdr["varstore_id"] else None
    q.varstore = vs
    try:
        if qtype in ("one_of", "numeric"):
            if len(raw) >= 14:
                flags = raw[13]
                width = 1 << (flags & 0x03)
                q.width = width
                need = 14 + 3 * width
                if len(raw) >= need:
                    q.min_value = int.from_bytes(
                        raw[14:14 + width], "little")
                    q.max_value = int.from_bytes(
                        raw[14 + width:14 + 2 * width], "little")
                    q.step_value = int.from_bytes(
                        raw[14 + 2 * width:14 + 3 * width], "little")
                q.extra["flags"] = flags
        elif qtype == "checkbox":
            q.width = 1
            if len(raw) >= 14:
                flags = raw[13]
                q.extra["flags"] = flags
                q.default_value = bool(flags & 0x01)
        elif qtype == "date":
            q.width = 4
            if len(raw) >= 14:
                q.extra["flags"] = raw[13]
        elif qtype == "time":
            q.width = 3
            if len(raw) >= 14:
                q.extra["flags"] = raw[13]
        elif qtype == "string":
            if len(raw) >= 16:
                q.extra["min_size"] = raw[13]
                q.extra["max_size"] = raw[14]
                q.extra["flags"] = raw[15]
        elif qtype == "password":
            if len(raw) >= 17:
                q.extra["min_size"] = _u16(raw, 13)
                q.extra["max_size"] = _u16(raw, 15)
        elif qtype == "ordered_list":
            if len(raw) >= 15:
                q.extra["max_containers"] = raw[13]
                q.extra["flags"] = raw[14]
        elif qtype == "action":
            if len(raw) >= 15:
                q.extra["config_id"] = _u16(raw, 13)
            q.extra["question_id"] = hdr["question_id"]
        elif qtype == "ref":
            if len(raw) >= 15:
                q.extra["ref_form_id"] = _u16(raw, 13)
            if len(raw) >= 17:
                q.extra["ref_question_id"] = _u16(raw, 15)
    except (ValueError, struct.error):
        pass
    # Options and Default children (inside the question's scope).
    if qtype in ("one_of", "ordered_list"):
        for opt_node in _collect_descendants(node, OP_ONE_OF_OPTION, True):
            try:
                raw_o = opt_node.raw
                if len(raw_o) < 6:
                    continue
                label = _u16(raw_o, 2)
                flags = raw_o[4]
                typ = raw_o[5]
                value, _ = decode_type_value(raw_o, 5, len(raw_o))
                opt = RawOption(
                    value=value, label_id=label, flags=flags, type=typ,
                    default=bool(flags & 0x10),
                    default_mfg=bool(flags & 0x20))
                q.options.append(opt)
                if opt.default and q.default_value is None:
                    q.default_value = value
            except (ValueError, struct.error):
                continue
    for def_node in _collect_descendants(node, OP_DEFAULT, True):
        try:
            raw_d = def_node.raw
            if len(raw_d) < 5:
                continue
            default_id = _u16(raw_d, 2)
            value, _ = decode_type_value(raw_d, 4, len(raw_d))
            if default_id == 0:
                q.default_value = value
        except (ValueError, struct.error):
            continue
    return q


def _parse_formset(node: IfrNode) -> FormSetDef:
    raw = node.raw
    guid = _uuid(raw[2:18]) if len(raw) >= 18 else None
    title = _u16(raw, 18) if len(raw) >= 20 else 0
    help_id = _u16(raw, 20) if len(raw) >= 22 else 0
    fs = FormSetDef(guid=guid, title_id=title, help_id=help_id, node=node)
    # VarStores anywhere in this formset (before forms, usually).
    for vnode in _collect_descendants(node, OP_VARSTORE):
        vs = _parse_varstore(vnode)
        if vs is not None:
            fs.varstores[vs.varstore_id] = vs
    for op in (OP_VARSTORE_NAME_VALUE, OP_VARSTORE_EFI, OP_VARSTORE_DEVICE):
        for vnode in _collect_descendants(node, op):
            vs = _parse_varstore(vnode)
            if vs is not None:
                fs.varstores.setdefault(vs.varstore_id, vs)
    # Forms declared below this formset.
    forms: list[FormDef] = []
    for fnode in _collect_descendants(node, OP_FORM):
        fr = fnode.raw
        form_id = _u16(fr, 2) if len(fr) >= 4 else 0
        title_id = _u16(fr, 4) if len(fr) >= 6 else 0
        forms.append(FormDef(form_id=form_id, title_id=title_id, node=fnode))
    # Refs (menu references) can target forms in this or another formset.
    refs: list[tuple[int | None, str | None]] = []
    for rnode in _collect_descendants(node, OP_REF, descend_forms=True):
        rr = rnode.raw
        fid = None
        fsguid = None
        if len(rr) >= 15:
            fid = _u16(rr, 13)
        if len(rr) >= 33:
            fsguid = _uuid(rr[17:33])
        refs.append((fid, fsguid))
    fs.refs = refs
    fs.forms = forms
    if forms:
        # The first form of a FormSet is the entry point shown by the
        # browser; any other form must be reachable through a Ref/Goto.
        referenced: set[int] = set()
        for fid, fsguid in refs:
            if fid is None:
                continue
            if fsguid and fs.guid and fsguid != fs.guid:
                continue
            referenced.add(fid)
        for idx, form in enumerate(forms):
            form.reachable = (idx == 0) or (form.form_id in referenced)
    # Walk tree in order, collecting questions with active conditions.
    form_by_node: dict[int, FormDef] = {id(f.node): f for f in forms}

    def walk(container: IfrNode, current_form: FormDef | None,
             conditions: list[RawCondition], inside_formset: bool) -> None:
        for child in container.children:
            op = child.opcode
            if op == OP_FORM_SET:
                if child is node:
                    walk(child, None, conditions, True)
                continue
            if op in CONDITION_OPCODES:
                cond = _parse_condition(child)
                new_conditions = conditions + [cond]
                # Walk the statements enclosed by this condition.  The
                # expression children were already consumed by
                # _parse_condition; skip them here.
                skipped = {id(x) for x in cond.expr_nodes}
                wrapper = IfrNode(child.opcode, child.offset, child.length,
                                  child.scope, child.data,
                                  [c for c in child.children
                                   if id(c) not in skipped],
                                  child.scope_end)
                walk(wrapper, current_form, new_conditions, inside_formset)
                continue
            if op == OP_FORM:
                form = form_by_node.get(id(child))
                if form is None:
                    fr = child.raw
                    form = FormDef(
                        _u16(fr, 2) if len(fr) >= 4 else 0,
                        _u16(fr, 4) if len(fr) >= 6 else 0, child)
                    fs.forms.append(form)
                walk(child, form, conditions, inside_formset)
                continue
            if op == OP_TEXT:
                q = _parse_question(child, "text", current_form,
                                    conditions, fs.varstores)
                fs.questions.append(q)
                continue
            if op in QUESTION_OPCODES:
                q = _parse_question(child, QUESTION_OPCODES[op], current_form,
                                    conditions, fs.varstores)
                fs.questions.append(q)
                continue
            if op == OP_REF:
                # Navigation entry, recorded above for reachability.
                continue
            if op == OP_FORM_SET:
                continue
            if child.children:
                walk(child, current_form, conditions, inside_formset)

    walk(node, None, [], True)
    # Recompute reachability now that refs collected across formsets are
    # resolved later by caller; per-formset refs are enough for now.
    return fs


def _parse_hii_package_list(blob: bytes, off: int,
                            leaf: SectionNode | None
                            ) -> HiiPackageList | None:
    n = len(blob)
    if off < 0 or off + 24 > n:
        return None
    total = _u32(blob, off + 16)
    if total < 24 or off + total > n:
        return None
    end = off + total
    pos = off + 20
    packages: list[PackageRef] = []
    has_forms = False
    has_strings = False
    saw_end = False
    while pos + 4 <= end:
        word = _u32(blob, pos)
        plen = word & 0xFFFFFF
        ptype = (word >> 24) & 0xFF
        if plen < 4 or pos + plen > end:
            return None
        if ptype == HII_PKG_FORMS:
            data = blob[pos + 4:pos + plen]
            if len(data) < 4 or data[0] not in (OP_FORM_SET, 0x0F):
                return None
            has_forms = True
        elif ptype == HII_PKG_STRINGS:
            if plen < 0x2F:
                return None
            has_strings = True
        packages.append(PackageRef(offset=pos, length=plen, type=ptype))
        pos += plen
        if ptype == HII_PKG_END:
            saw_end = True
            break
    if saw_end:
        if blob[pos:end].strip(b"\x00\xff") != b"":
            return None
    elif pos != end:
        return None
    if not (has_forms or has_strings):
        return None
    guid = _uuid(blob[off:off + 16])
    return HiiPackageList(
        leaf=leaf, blob=blob, list_offset=off, list_length=total,
        guid=guid, packages=packages,
        patchable=bool(leaf is not None and leaf.patchable))


def _standalone_packages(blob: bytes,
                         leaf: SectionNode | None) -> list[HiiPackageList]:
    """Phoenix-style layout: HII packages stored standalone in the PE
    image (no package-list header; the driver registers them by GUID
    from code).  Pair every forms package with the string packages in
    the same blob."""
    n = len(blob)
    forms: list[PackageRef] = []
    strings: list[PackageRef] = []
    off = 0
    while off + 4 <= n:
        word = _u32(blob, off)
        plen = word & 0xFFFFFF
        ptype = (word >> 24) & 0xFF
        if 0x20 < plen <= n - off:
            if ptype == HII_PKG_FORMS and off + 8 <= n and \
                    blob[off + 4] == OP_FORM_SET and \
                    0x10 <= blob[off + 5] <= plen:
                forms.append(PackageRef(off, plen, ptype))
                off += plen
                continue
            if ptype == HII_PKG_STRINGS and plen > 0x40:
                hdr = _u32(blob, off + 4)
                info = _u32(blob, off + 8)
                lang = blob[off + 0x2E:off + 0x36]
                if hdr == info and 0x2C <= hdr <= 0x40 and \
                        lang[:2].isalpha() and b"-" in lang:
                    strings.append(PackageRef(off, plen, ptype))
                    off += plen
                    continue
        off += 1
    out: list[HiiPackageList] = []
    for form_pkg in forms:
        guid = None
        # FormSet GUID sits after opcode/length/flags in the IFR.
        gpos = form_pkg.offset + 4 + 3
        if gpos + 16 <= n:
            guid = _uuid(blob[gpos:gpos + 16])
        out.append(HiiPackageList(
            leaf=leaf, blob=blob, list_offset=form_pkg.offset,
            list_length=form_pkg.length, guid=guid,
            packages=[form_pkg] + strings,
            patchable=bool(leaf is not None and leaf.patchable),
            standalone=True))
    return out


def find_hii_package_lists(blob: bytes, leaf: SectionNode | None
                           ) -> list[HiiPackageList]:
    out: list[HiiPackageList] = []
    n = len(blob)
    off = 0
    while off + 24 <= n:
        # Cheap pre-filter: package header at offset+20 has its type in
        # the last byte of the 4-byte word at offset+23.
        ptype = blob[off + 23]
        if ptype in (HII_PKG_FORMS, HII_PKG_STRINGS, HII_PKG_GUID,
                     HII_PKG_END, 0xE0):
            plist = _parse_hii_package_list(blob, off, leaf)
            if plist is not None:
                out.append(plist)
                off += max(plist.list_length, 1)
                continue
        off += 1
    if not out:
        out = _standalone_packages(blob, leaf)
    return out


def _ffs_ui_name(sections: list[SectionNode]) -> str:
    stack = list(sections)
    while stack:
        node = stack.pop()
        if node.leaf_kind == "ui":
            payload = node.payload() or b""
            text, _ = _ucs2_string(payload, 0, len(payload))
            if text.strip():
                return text.strip()
        else:
            stack.extend(node.children)
    return ""


def parse_ffs(data: bytes, fv: bb.Fv, pos: int, size: int,
              warnings: list[str]) -> FfsFile | None:
    if size < 24 or pos + size > len(data):
        return None
    header = data[pos:pos + 24]
    attrs = header[0x13]
    header_size = 32 if attrs & 0x01 else 24
    if header_size > size:
        return None
    guid = _uuid(header[:16]) or "00000000-0000-0000-0000-000000000000"
    ftype = header[0x12]
    state_raw = header[0x17]
    sub_warn: list[str] = []
    sections = parse_sections(data, pos + header_size, pos + size, 0,
                              sub_warn)
    if sections:
        warnings.extend(sub_warn)
    else:
        # Raw / FV-image / vendor-defined body: not a section stream.
        # Keep it as one scannable leaf (HII may live directly in it)
        # instead of reporting a bogus section error.
        body = data[pos + header_size:pos + size]
        if body.strip(b"\xff\x00"):
            leaf = SectionNode(
                stype=0x19, data=data, offset=pos + header_size,
                size=size - header_size, header_len=0,
                leaf_kind="other", payload_rel=0, patchable=False)
            sections = [leaf]
    ffs = FfsFile(offset=pos, size=size, header_size=header_size, guid=guid,
                  ftype=ftype, attrs=attrs, state_raw=state_raw,
                  sections=sections, ui_name=_ffs_ui_name(sections))
    return ffs


def _scan_hii_main(image: bytes, depth: int = 0) -> HiiScan:
    """Find every HII forms package in `image` and parse it.

    `run_uefiextract` is accepted for API compatibility; the built-in
    section walker is the UEFIExtract-equivalent decompressor and does
    not require the external binary.  Tiano-compressed sections are
    reported as warnings instead of being guessed.
    """
    scan = HiiScan(image=image)
    fvs = bb.scan_fvs(image)
    if not fvs:
        scan.warnings.append("FVが見つからない（HII/IFRは検出できない）")
        return scan
    for fv in fvs:
        if bb.is_nv_store_fv(image, fv):
            continue
        for pos, size in bb._iter_ffs_files(image, fv):
            if size < 24:
                continue
            try:
                ffs = parse_ffs(image, fv, pos, size, scan.warnings)
            except Exception as e:  # noqa: BLE001
                scan.warnings.append(f"FFS解析失敗 @0x{pos:x}: {e}")
                continue
            if ffs is None:
                continue
            scan.files.append(ffs)
            # Recurse into a nested FV that only exists after
            # decompression (its modules are not in the outer image).
            if depth < 3:
                stack = list(ffs.sections)
                while stack:
                    node = stack.pop()
                    stack.extend(node.children)
                    if node.leaf_kind != "fv_image" or node.data is image:
                        continue
                    payload = node.payload()
                    if not payload or b"_FVH" not in payload:
                        continue
                    sub = _scan_hii_main(payload, depth + 1)
                    for doc in sub.docs:
                        doc.container_ffs = ffs
                        doc.container_leaf = node
                        doc.container_image = payload
                        scan.docs.append(doc)
                    scan.files.extend(sub.files)
                    scan.warnings.extend(sub.warnings)
            # Collect package lists in this module and parse all string
            # packages first so forms can resolve IDs.
            plists: list[HiiPackageList] = []
            for leaf in ffs.leaves():
                if leaf.leaf_kind == "fv_image":
                    continue  # inner FV modules are scanned themselves
                payload = leaf.payload()
                if not payload:
                    continue
                for plist in find_hii_package_lists(payload, leaf):
                    plists.append(plist)
            if not plists:
                continue
            merged_strings: dict[str, dict[int, str]] = {}
            for plist in plists:
                for pkg in plist.packages:
                    if pkg.type != HII_PKG_STRINGS:
                        continue
                    try:
                        lang, smap = parse_hii_string_package(
                            plist.blob[pkg.offset:pkg.offset + pkg.length])
                    except Exception as e:  # noqa: BLE001
                        scan.warnings.append(
                            f"文字列パッケージ解析失敗 @0x{ffs.offset:x}: {e}")
                        continue
                    merged_strings.setdefault(lang, {}).update(smap)
            for plist in plists:
                for pkg in plist.packages:
                    if pkg.type != HII_PKG_FORMS:
                        continue
                    forms_abs = pkg.offset + 4
                    forms_data = plist.blob[pkg.offset + 4:
                                            pkg.offset + pkg.length]
                    root, errors = parse_ifr_tree(forms_data)
                    doc = FormSetDoc(
                        ffs=ffs, package_list=plist, package=pkg,
                        forms_data=forms_data, forms_abs_offset=forms_abs,
                        strings=merged_strings, errors=list(errors), root=root)
                    # Only top-level FormSet scopes (normally direct
                    # children of the forms-package root).
                    fs_nodes = [n for n in root.children
                                if n.opcode == OP_FORM_SET]
                    if not fs_nodes:
                        fs_nodes = _collect_descendants(root, OP_FORM_SET)
                    for fs_node in fs_nodes:
                        try:
                            fs = _parse_formset(fs_node)
                        except (ValueError, struct.error) as e:
                            doc.errors.append(f"FormSet解析失敗: {e}")
                            continue
                        # Resolve refs across the same forms package.
                        doc.formsets.append(fs)
                    if doc.formsets:
                        # Cross-formset refs update reachability.
                        all_forms: list[FormDef] = [
                            f for fs in doc.formsets for f in fs.forms]
                        for fs in doc.formsets:
                            referenced: set[int] = set()
                            for fid, fsguid in fs.refs:
                                if fid is None:
                                    continue
                                if fsguid and fs.guid and fsguid != fs.guid:
                                    continue
                                referenced.add(fid)
                            for idx, form in enumerate(fs.forms):
                                form.reachable = ((idx == 0)
                                                  or form.form_id in referenced)
                            for q in fs.questions:
                                if q.form_id is not None:
                                    matches = [f for f in fs.forms
                                               if f.form_id == q.form_id]
                                    if matches:
                                        q.form_reachable = matches[0].reachable
                        scan.docs.append(doc)
                    elif forms_data.strip(b"\xff\x00"):
                        scan.warnings.append(
                            f"FormSetのないformsパッケージ @0x{ffs.offset:x}")
    return scan


def _docs_from_plists(ffs: FfsFile, plists: list[HiiPackageList],
                      scan: HiiScan) -> None:
    """Parse forms/strings packages of one module into scan.docs."""
    merged_strings: dict[str, dict[int, str]] = {}
    for plist in plists:
        for pkg in plist.packages:
            if pkg.type != HII_PKG_STRINGS:
                continue
            try:
                lang, smap = parse_hii_string_package(
                    plist.blob[pkg.offset:pkg.offset + pkg.length])
            except Exception as e:  # noqa: BLE001
                scan.warnings.append(
                    f"文字列パッケージ解析失敗 @0x{ffs.offset:x}: {e}")
                continue
            merged_strings.setdefault(lang, {}).update(smap)
    for plist in plists:
        for pkg in plist.packages:
            if pkg.type != HII_PKG_FORMS:
                continue
            forms_data = plist.blob[pkg.offset + 4:pkg.offset + pkg.length]
            root, errors = parse_ifr_tree(forms_data)
            doc = FormSetDoc(
                ffs=ffs, package_list=plist, package=pkg,
                forms_data=forms_data, forms_abs_offset=pkg.offset + 4,
                strings=merged_strings, errors=list(errors), root=root)
            fs_nodes = [n for n in root.children
                        if n.opcode == OP_FORM_SET]
            if not fs_nodes:
                fs_nodes = _collect_descendants(root, OP_FORM_SET)
            for fs_node in fs_nodes:
                try:
                    doc.formsets.append(_parse_formset(fs_node))
                except (ValueError, struct.error) as e:
                    doc.errors.append(f"FormSet解析失敗: {e}")
            if doc.formsets and any(fs.forms or fs.questions
                                    for fs in doc.formsets):
                for fs in doc.formsets:
                    referenced = {fid for fid, fsguid in fs.refs
                                  if fid is not None
                                  and not (fsguid and fs.guid
                                           and fsguid != fs.guid)}
                    for idx, form in enumerate(fs.forms):
                        form.reachable = (idx == 0
                                          or form.form_id in referenced)
                    for q in fs.questions:
                        if q.form_id is not None:
                            matches = [f for f in fs.forms
                                       if f.form_id == q.form_id]
                            if matches:
                                q.form_reachable = matches[0].reachable
                scan.docs.append(doc)


def scan_hii(image: bytes, run_uefiextract: bool = False) -> HiiScan:
    """Find every HII forms package in `image` and parse it.

    Primary path walks FVs/FFS/sections (UEFIExtract-equivalent,
    including LZMA/EFI/Tiano decompression).  If that finds nothing
    (Insyde-style layouts: HII inside a nested/compressed FV image or
    directly in a raw region), fall back to scanning nested FV blobs
    and then the whole image for HII package lists.  Fallback hits are
    detection-only (not patchable) because their exact container is
    not proven.
    """
    scan = _scan_hii_main(image)
    if not scan.docs:
        blobs: list[bytes] = []
        for ffs in scan.files:
            stack = list(ffs.sections)
            while stack:
                node = stack.pop()
                if node.inner and b"_FVH" in node.inner:
                    blobs.append(node.inner)
                payload = node.payload()
                if payload and b"_FVH" in payload:
                    blobs.append(payload)
                stack.extend(node.children)
        for blob in blobs:
            sub = _scan_hii_main(blob)
            for doc in sub.docs:
                doc.package_list.leaf = None
                doc.package_list.patchable = False
                scan.docs.append(doc)
            scan.files.extend(sub.files)
            if scan.docs:
                scan.warnings.append(
                    "入れ子FVの中からHIIを検出した（検出のみ・"
                    "表示パッチは不可）")
                break
    if not scan.docs:
        plists = find_hii_package_lists(image, None)
        if plists:
            pseudo = FfsFile(offset=0, size=len(image), header_size=0,
                             guid=plists[0].guid or
                             "00000000-0000-0000-0000-000000000000",
                             ftype=0, attrs=0, state_raw=0)
            _docs_from_plists(pseudo, plists, scan)
            if scan.docs:
                scan.warnings.append(
                    "イメージ全体の走査でHIIを検出した（検出のみ・"
                    "表示パッチは不可）")
    if not scan.docs:
        leaves = [leaf for ffs in scan.files for leaf in ffs.leaves()]
        kinds: dict[str, int] = {}
        for leaf in leaves:
            kinds[leaf.leaf_kind or "?"] = kinds.get(leaf.leaf_kind or "?", 0) + 1
        ui_names = [ffs.ui_name for ffs in scan.files if ffs.ui_name]
        setup_like = [n for n in ui_names
                      if "setup" in n.lower() or "hii" in n.lower()
                      or "form" in n.lower()]
        scan.warnings.append(
            f"走査内訳: FFSファイル{len(scan.files)}件 "
            f"リーフ{len(leaves)}件 {kinds} "
            f"UI名{len(ui_names)}件 setup系={setup_like[:8]}")
    seen: set[str] = set()
    scan.warnings = [w for w in scan.warnings
                     if not (w in seen or seen.add(w))]
    return scan


# ------------------------------------------------------------- FFS rebuild

class SectionRebuildError(ValueError):
    pass


def _set_section_size(prefix: bytearray, total: int, header_len: int) -> None:
    if total < header_len:
        raise SectionRebuildError("セクションサイズがヘッダより小さい")
    if header_len == 4:
        if total > 0xFFFFFF:
            raise SectionRebuildError("セクションが24bitサイズを超える")
        prefix[0:3] = total.to_bytes(3, "little")
    else:
        prefix[0:3] = b"\xff\xff\xff"
        prefix[4:8] = struct.pack("<I", total)


def _recompress(payload: bytes, prefix4: bool) -> bytes:
    # Try a few presets and take the smallest; this raises the chance
    # the rebuilt module still fits in its original FFS area.
    best: bytes | None = None
    for preset in (6, 9):
        try:
            comp = lzma.compress(payload, format=lzma.FORMAT_ALONE,
                                 preset=preset)
        except lzma.LZMAError:
            continue
        if best is None or len(comp) < len(best):
            best = comp
    if best is None:
        raise SectionRebuildError("LZMA再圧縮に失敗した")
    if prefix4:
        return struct.pack("<I", len(payload)) + best
    return best


def rebuild_ffs(image: bytes, ffs: FfsFile,
                leaf_payloads: dict[int, bytes]) -> bytes:
    """Return a copy of `image` with one FFS file rebuilt.

    `leaf_payloads` maps `id(SectionNode)` (a raw/freeform leaf inside
    `ffs`) to its complete replacement payload.  All ancestor sections
    are rebuilt (LZMA recompressed, CRC32 recalculated, sizes updated).
    The FFS file keeps its original offset and byte size; if the new
    content does not fit, SectionRebuildError is raised.
    """
    if not leaf_payloads:
        return image
    changed_any = False

    def serialize_stream(nodes: list[SectionNode]) -> tuple[bytes, bool]:
        out = bytearray()
        changed = False
        for idx, child in enumerate(nodes):
            raw, ch = serialize_node(child)
            changed = changed or ch
            out += raw
            pad_len = (-len(raw)) % 4
            if idx == len(nodes) - 1 and not child.pad:
                pad_len = 0  # original stream had no trailing pad
            if not ch and len(child.pad) == pad_len:
                out += child.pad
            elif pad_len:
                out += b"\x00" * pad_len
        return bytes(out), changed

    def make_leaf(node: SectionNode, new_payload: bytes) -> bytes:
        old_payload = node.payload()
        if old_payload is None:
            raise SectionRebuildError("葉セクションのpayloadを読めない")
        if new_payload == old_payload:
            return node.raw()
        if not node.patchable:
            raise SectionRebuildError("このセクション種別は書き換え対象にできない")
        prefix = bytearray(node.raw()[:node.payload_rel])
        header_len = node.header_len
        total = node.payload_rel + len(new_payload)
        _set_section_size(prefix, total, header_len)
        return bytes(prefix) + new_payload

    def serialize_node(node: SectionNode) -> tuple[bytes, bool]:
        nonlocal changed_any
        # Leaf section
        if node.leaf_kind is not None:
            if id(node) in leaf_payloads:
                raw = make_leaf(node, leaf_payloads[id(node)])
                if raw != node.raw():
                    changed_any = True
                    return raw, True
            return node.raw(), False
        # Compression section (0x01)
        if node.stype == 0x01:
            if not node.children:
                return node.raw(), False
            stream, changed = serialize_stream(node.children)
            if not changed:
                return node.raw(), False
            ctype = node.comp_type
            if ctype == 0:
                payload = stream
            elif ctype == 1:
                payload = efi_compress(stream, version=1)
                if efi_decompress(payload, version=1) != stream:
                    raise SectionRebuildError(
                        "EFI標準圧縮の再圧縮検証に失敗した")
            elif ctype == 2:
                payload = _recompress(stream, node.lzma_prefix4)
            else:
                raise SectionRebuildError(
                    f"未対応の圧縮種別 {ctype} は再構築できない")
            h = node.header_len
            prefix = bytearray(node.raw()[:h])
            body = struct.pack("<I", len(stream)) + bytes([ctype]) + payload
            total = h + len(body)
            _set_section_size(prefix, total, h)
            changed_any = True
            return bytes(prefix) + body, True
        # GUID-defined section (0x02)
        if node.stype == 0x02:
            if not node.children:
                return node.raw(), False
            stream, changed = serialize_stream(node.children)
            if not changed:
                return node.raw(), False
            payload_rel = node.payload_rel
            if payload_rel <= 0:
                raise SectionRebuildError("GUIDセクションのpayload位置が不明")
            h = node.header_len
            if node.guid == TIANO_GUID:
                payload = efi_compress(stream, version=2)
                if efi_decompress(payload, version=2) != stream:
                    raise SectionRebuildError(
                        "Tiano再圧縮の検証に失敗した")
                prefix = bytearray(node.raw()[:payload_rel])
                body = payload
            elif node.guid == LZMA_GUID:
                payload = _recompress(stream, node.lzma_prefix4)
                prefix = bytearray(node.raw()[:payload_rel])
                body = payload
            elif node.guid == CRC32_GUID and payload_rel >= h + 24:
                prefix = bytearray(node.raw()[:payload_rel])
                if len(prefix) < 4:
                    raise SectionRebuildError("CRC32格納位置が不正")
                crc = binascii.crc32(stream) & 0xFFFFFFFF
                prefix[-4:] = struct.pack("<I", crc)
                body = stream
            else:
                # Unknown opaque wrapper: preserve its header bytes and
                # replace payload with the rebuilt child section stream.
                prefix = bytearray(node.raw()[:payload_rel])
                body = stream
            total = len(prefix) + len(body)
            _set_section_size(prefix, total, h)
            changed_any = True
            return bytes(prefix) + body, True
        # Container with children and no custom wrapper (should not
        # normally happen) - preserve raw.
        if node.children:
            stream, changed = serialize_stream(node.children)
            if changed:
                raise SectionRebuildError(
                    f"未知のコンテナ種別 0x{node.stype:02x} は再構築できない")
        return node.raw(), False

    new_stream, root_changed = serialize_stream(ffs.sections)
    if not root_changed or not changed_any:
        return image
    body_size = ffs.size - ffs.header_size
    if len(new_stream) > body_size:
        raise SectionRebuildError(
            f"再圧縮後が元の領域に収まらない（{len(new_stream)} > {body_size} バイト）")
    body = new_stream + b"\xff" * (body_size - len(new_stream))
    header = bytearray(image[ffs.offset:ffs.offset + ffs.header_size])
    attrs = header[0x13]
    file_sum = (-sum(body)) & 0xFF if attrs & 0x40 else header[0x11]
    header[0x10] = 0
    header[0x11] = 0
    header[0x17] = 0
    header[0x10] = (-sum(header)) & 0xFF
    header[0x11] = file_sum
    new_file = bytes(header) + body
    if len(new_file) != ffs.size:
        raise SectionRebuildError("FFSファイルサイズが変わった")
    out = bytearray(image)
    out[ffs.offset:ffs.offset + ffs.size] = new_file
    return bytes(out)


def ffs_checksums_valid(data: bytes, offset: int, size: int) -> tuple[bool, str]:
    """Validate FFS header and data checksums at the given image range."""
    if offset < 0 or size < 24 or offset + size > len(data):
        return False, "範囲外"
    header = bytearray(data[offset:offset + 24])
    attrs = header[0x13]
    hdr_size = 32 if attrs & 0x01 else 24
    if hdr_size > size:
        return False, "ヘッダサイズ異常"
    stored_size = int.from_bytes(header[0x14:0x17], "little")
    if attrs & 0x01:
        stored_size = struct.unpack_from("<Q", data, offset + 0x18)[0]
    if stored_size != size:
        return False, f"FFSサイズ不一致 {stored_size} != {size}"
    h = bytearray(data[offset:offset + hdr_size])
    h[0x11] = 0
    h[0x17] = 0
    if sum(h) & 0xFF != 0:
        return False, "FFSヘッダチェックサム不一致"
    if attrs & 0x40:
        body = data[offset + hdr_size:offset + size]
        if (sum(body) + data[offset + 0x11]) & 0xFF != 0:
            return False, "FFSファイルチェックサム不一致"
    return True, "OK"
