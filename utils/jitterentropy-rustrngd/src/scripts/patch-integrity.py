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
from dataclasses import dataclass
import struct
import sys

INTEGRITY_TAG = b"JENTRNG_INTG_V2\0"
PLACEHOLDER_BYTE = 0xEE
MAC_SIZE = 64
KEY_SIZE = MAC_SIZE

EI_MAGIC = b"\x7fELF"
PT_LOAD = 1
PF_X = 1
PF_R = 4

INTEGRITY_BLOCK_SIZE = len(INTEGRITY_TAG) + KEY_SIZE + MAC_SIZE


@dataclass
class ElfLayout:
    record_offset: int
    hash_ranges: list[tuple[int, int]]
    ehsize: int
    phnum: int


def find_record(data: bytes, loads: list[tuple[int, int, int]]) -> int:
    def readable(start: int, end: int) -> bool:
        return any(
            flags & PF_R and load_start <= start and end <= load_end
            for load_start, load_end, flags in loads
        )

    record_offset = None
    offset = data.find(INTEGRITY_TAG)
    while offset != -1:
        if readable(offset, offset + len(INTEGRITY_TAG)):
            if record_offset is not None:
                raise ValueError("multiple integrity tags in readable load segments")
            record_offset = offset
        offset = data.find(INTEGRITY_TAG, offset + 1)

    if record_offset is None:
        raise ValueError("integrity tag not found in readable load segments")
    if not readable(record_offset, record_offset + INTEGRITY_BLOCK_SIZE):
        raise ValueError("integrity record extends beyond its load segment")
    return record_offset


def parse_elf_layout(data: bytes) -> ElfLayout:
    if len(data) < 16:
        raise ValueError("ELF file too small")
    if data[:4] != EI_MAGIC:
        raise ValueError("not an ELF file")
    if data[4] not in (1, 2):
        raise ValueError("unsupported ELF class")
    if data[5] not in (1, 2):
        raise ValueError("unsupported ELF byte order")

    endian = "<" if data[5] == 1 else ">"
    is_64 = data[4] == 2
    ehsize, phentsize = (64, 56) if is_64 else (52, 32)
    if len(data) < ehsize:
        raise ValueError("ELF file too small")
    elf_type, version = struct.unpack_from(endian + "H2xI", data, 16)
    if data[6] != 1 or version != 1:
        raise ValueError("unsupported ELF version")
    if elf_type not in (2, 3):
        raise ValueError("unsupported ELF file type")

    if is_64:
        (phoff,) = struct.unpack_from(endian + "Q", data, 32)
        ehsize_offset = 52
    else:
        (phoff,) = struct.unpack_from(endian + "I", data, 28)
        ehsize_offset = 40
    raw_ehsize, raw_phentsize, phnum = struct.unpack_from(
        endian + "HHH", data, ehsize_offset
    )
    if raw_ehsize != ehsize:
        raise ValueError("invalid ELF header size")
    if raw_phentsize != phentsize:
        raise ValueError("invalid program header size")
    if phnum in (0, 0xFFFF):
        raise ValueError("invalid program header count")
    if phoff < ehsize:
        raise ValueError("invalid program header offset")
    phdr_end = phoff + phnum * phentsize
    if phdr_end > len(data):
        raise ValueError("program header table extends beyond file")

    loads = []
    for idx in range(phnum):
        entry = phoff + idx * phentsize
        (p_type,) = struct.unpack_from(endian + "I", data, entry)
        if p_type != PT_LOAD:
            continue
        if is_64:
            flags, offset, filesz, memsz = struct.unpack_from(
                endian + "IQ16xQQ", data, entry + 4
            )
        else:
            offset, filesz, memsz, flags = struct.unpack_from(
                endian + "I8xIII", data, entry + 4
            )
        if filesz > memsz:
            raise ValueError(f"load segment {idx} file size exceeds memory size")
        if filesz == 0:
            continue
        end = offset + filesz
        if end > len(data):
            raise ValueError(f"load segment {idx} extends beyond file")
        loads.append((offset, end, flags))

    record_offset = find_record(data, loads)
    record_end = record_offset + INTEGRITY_BLOCK_SIZE
    if record_offset < ehsize or (record_offset < phdr_end and record_end > phoff):
        raise ValueError("integrity record overlaps ELF metadata")
    exclusions = sorted(((0, ehsize), (phoff, phdr_end), (record_offset, record_end)))

    ranges = []
    for load_start, load_end, flags in loads:
        if not flags & PF_X:
            continue
        pos = load_start
        for cut_start, cut_end in exclusions:
            start, end = max(cut_start, load_start), min(cut_end, load_end)
            if start < end:
                if pos < start:
                    ranges.append((pos, start - pos))
                pos = max(pos, end)
        if pos < load_end:
            ranges.append((pos, load_end - pos))
    if not ranges:
        raise ValueError("no hashable data in executable load segments")
    ranges.sort(key=lambda item: item[0])
    return ElfLayout(record_offset, ranges, ehsize, phnum)


def main():
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <binary_path>", file=sys.stderr)
        sys.exit(1)

    binary_path = sys.argv[1]

    with open(binary_path, "r+b") as f:
        data = f.read()
        layout = parse_elf_layout(data)
        tag_off = layout.record_offset
        key_off = tag_off + len(INTEGRITY_TAG)
        hmac_off = key_off + KEY_SIZE
        block_end = hmac_off + MAC_SIZE
        key = data[key_off:hmac_off]

        if data[hmac_off:block_end] != bytes([PLACEHOLDER_BYTE]) * MAC_SIZE:
            print(
                "WARNING: HMAC slot already contains non-placeholder data; re-patching",
                file=sys.stderr,
            )

        digest = hmac.new(key, digestmod="sha3_512")
        view = memoryview(data)
        for offset, size in layout.hash_ranges:
            digest.update(view[offset : offset + size])
        mac = digest.digest()

        f.seek(hmac_off)
        f.write(mac)

    print(f"Patched integrity HMAC in {binary_path}")
    print(f"  ehsize={layout.ehsize}  phnum={layout.phnum}")
    for offset, size in layout.hash_ranges:
        print(f"  hashed range  offset=0x{offset:08x}  size={size}")
    print(f"  tag at offset 0x{tag_off:08x}")
    print(f"  block excluded: 0x{tag_off:08x}..0x{tag_off + INTEGRITY_BLOCK_SIZE:08x}")
    print(f"  HMAC: {mac.hex()}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"patch-integrity: {error}")
