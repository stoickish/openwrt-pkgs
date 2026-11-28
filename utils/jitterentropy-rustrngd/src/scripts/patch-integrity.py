#!/usr/bin/env python3
"""Post-build script: patch the integrity HMAC into the jitterentropy-rustrngd binary.

Finds the JENTRNG_INTG_V2 tag in the binary, reads the embedded 64-byte HMAC key,
and computes HMAC-SHA3-512 over executable PT_LOAD segments. It excludes the
ELF header, program headers, and integrity block, then writes the 64-byte MAC
into the integrity block.

Uses program headers (not section headers) so the runtime check works on
stripped binaries.  Excludes the ELF header because APK packaging may zero
out section-header pointer fields that live inside the first LOAD segment.
"""

import hmac
import struct
import sys
from typing import Union

INTEGRITY_TAG = b"JENTRNG_INTG_V2\0"
PLACEHOLDER_BYTE = 0xEE
MAC_SIZE = 64
KEY_SIZE = MAC_SIZE

EI_MAGIC = b"\x7fELF"
EI_CLASS = 4
EI_DATA = 5

PT_LOAD = 1
PF_X = 1

INTEGRITY_BLOCK_SIZE = len(INTEGRITY_TAG) + KEY_SIZE + MAC_SIZE


def read_u16(data: Union[bytes, bytearray], offset: int, le: bool) -> int:
    fmt = "<H" if le else ">H"
    return struct.unpack_from(fmt, data, offset)[0]


def read_u32(data: Union[bytes, bytearray], offset: int, le: bool) -> int:
    fmt = "<I" if le else ">I"
    return struct.unpack_from(fmt, data, offset)[0]


def read_u64(data: Union[bytes, bytearray], offset: int, le: bool) -> int:
    fmt = "<Q" if le else ">Q"
    return struct.unpack_from(fmt, data, offset)[0]


class ElfInfo:
    def __init__(self, data: Union[bytes, bytearray]):
        if len(data) < 64:
            raise ValueError("ELF file too small")
        if data[:4] != EI_MAGIC:
            raise ValueError("not an ELF file")

        self.is_64 = data[EI_CLASS] == 2
        self.le = data[EI_DATA] == 1

        if self.is_64:
            self.phoff = read_u64(data, 32, self.le)
            self.phentsize = read_u16(data, 54, self.le)
            self.phnum = read_u16(data, 56, self.le)
            self.ehsize = read_u16(data, 52, self.le)
        else:
            self.phoff = read_u32(data, 28, self.le)
            self.phentsize = read_u16(data, 42, self.le)
            self.phnum = read_u16(data, 44, self.le)
            self.ehsize = read_u16(data, 40, self.le)


def find_tag_offset(data: Union[bytes, bytearray]) -> int:
    offset = data.find(INTEGRITY_TAG)
    if offset == -1:
        raise ValueError(f"integrity tag {INTEGRITY_TAG!r} not found in binary")
    return offset


def collect_hash_ranges(
    data: Union[bytes, bytearray], info: ElfInfo
) -> list[tuple[int, int]]:
    if info.phnum == 0 or info.phoff == 0:
        raise ValueError("no program headers")

    tag_off = find_tag_offset(data)
    block_end = tag_off + INTEGRITY_BLOCK_SIZE
    ehsize = info.ehsize
    phdr_end = info.phoff + info.phnum * info.phentsize

    ranges = []

    for idx in range(info.phnum):
        off = info.phoff + idx * info.phentsize
        if off + info.phentsize > len(data):
            raise ValueError(f"program header entry {idx} extends beyond file")

        p_type = read_u32(data, off, info.le)
        if p_type != PT_LOAD:
            continue

        if info.is_64:
            p_flags = read_u32(data, off + 4, info.le)
            p_offset = read_u64(data, off + 8, info.le)
            p_filesz = read_u64(data, off + 32, info.le)
        else:
            p_flags = read_u32(data, off + 24, info.le)
            p_offset = read_u32(data, off + 4, info.le)
            p_filesz = read_u32(data, off + 16, info.le)

        if not (p_flags & PF_X):
            continue

        if p_filesz == 0:
            continue
        if p_offset + p_filesz > len(data):
            raise ValueError(f"executable load segment {idx} extends beyond file")

        seg_start = p_offset
        seg_end = p_offset + p_filesz

        cuts = []

        if block_end > seg_start and tag_off < seg_end:
            cuts.append((max(tag_off, seg_start), min(block_end, seg_end)))

        if ehsize > seg_start and 0 < seg_end:
            cuts.append((max(0, seg_start), min(ehsize, seg_end)))

        phdr_off = info.phoff
        if phdr_end > seg_start and phdr_off < seg_end:
            cuts.append((max(phdr_off, seg_start), min(phdr_end, seg_end)))

        cuts.sort()

        pos = seg_start
        for c_start, c_end in cuts:
            if c_start > pos:
                ranges.append((pos, c_start - pos))
            pos = max(pos, c_end)
        if pos < seg_end:
            ranges.append((pos, seg_end - pos))

    if not ranges:
        raise ValueError("no hashable data in executable load segments")

    ranges.sort(key=lambda r: r[0])
    return ranges


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <binary_path>", file=sys.stderr)
        sys.exit(1)

    binary_path = sys.argv[1]

    with open(binary_path, "rb") as f:
        data = bytearray(f.read())

    info = ElfInfo(data)
    ranges = collect_hash_ranges(data, info)

    tag_off = find_tag_offset(data)
    key_off = tag_off + len(INTEGRITY_TAG)
    hmac_off = key_off + KEY_SIZE
    block_end = hmac_off + MAC_SIZE
    if block_end > len(data):
        raise ValueError("integrity block extends beyond file")

    key = bytes(data[key_off:hmac_off])

    placeholder = data[hmac_off:block_end]
    expected_placeholder = bytes([PLACEHOLDER_BYTE]) * MAC_SIZE
    if placeholder != expected_placeholder:
        print(
            "WARNING: HMAC slot already contains non-placeholder data; re-patching",
            file=sys.stderr,
        )

    code_data = b"".join(data[offset : offset + size] for offset, size in ranges)

    mac = hmac.new(key, code_data, "sha3_512").digest()

    data[hmac_off:block_end] = mac

    with open(binary_path, "wb") as f:
        f.write(data)

    print(f"Patched integrity HMAC in {binary_path}")
    print(f"  ehsize={info.ehsize}  phnum={info.phnum}")
    for offset, size in ranges:
        print(f"  hashed range  offset=0x{offset:08x}  size={size}")
    print(f"  tag at offset 0x{tag_off:08x}")
    print(f"  block excluded: 0x{tag_off:08x}..0x{tag_off + INTEGRITY_BLOCK_SIZE:08x}")
    print(f"  HMAC: {mac.hex()}")


if __name__ == "__main__":
    main()
