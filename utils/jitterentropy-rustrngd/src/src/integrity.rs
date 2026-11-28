use crate::hmac;
use crate::jent_ffi::SHA3_512_DIGEST_SIZE;
use std::mem;
use std::ops::Range;
use zeroize::Zeroize;

pub const INTEGRITY_TAG: [u8; 16] = *b"JENTRNG_INTG_V2\0";
pub const PLACEHOLDER_BYTE: u8 = 0xEE;

#[repr(C)]
pub struct IntegrityBlock {
    pub tag: [u8; 16],
    pub key: [u8; SHA3_512_DIGEST_SIZE],
    pub hmac: [u8; SHA3_512_DIGEST_SIZE],
}

const EI_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_R: u32 = 4;

fn read_u16(data: &[u8], offset: usize, le: bool) -> u16 {
    let bytes = data[offset..offset + 2].try_into().unwrap();
    if le {
        u16::from_le_bytes(bytes)
    } else {
        u16::from_be_bytes(bytes)
    }
}

fn read_u32(data: &[u8], offset: usize, le: bool) -> u32 {
    let bytes = data[offset..offset + 4].try_into().unwrap();
    if le {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

fn read_u64(data: &[u8], offset: usize, le: bool) -> u64 {
    let bytes = data[offset..offset + 8].try_into().unwrap();
    if le {
        u64::from_le_bytes(bytes)
    } else {
        u64::from_be_bytes(bytes)
    }
}

struct LoadSegment {
    file: Range<usize>,
    flags: u32,
}

struct ElfLayout {
    record: Range<usize>,
    hash_ranges: Vec<(usize, usize)>,
}

fn file_range(offset: u64, size: u64, file_len: usize) -> Option<Range<usize>> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    (end <= file_len).then_some(start..end)
}

fn find_record(data: &[u8], loads: &[LoadSegment]) -> Result<Range<usize>, String> {
    let readable = |start, end| {
        loads
            .iter()
            .any(|load| load.flags & PF_R != 0 && load.file.start <= start && end <= load.file.end)
    };
    let mut tags = data
        .windows(INTEGRITY_TAG.len())
        .enumerate()
        .filter(|(offset, marker)| {
            *marker == INTEGRITY_TAG && readable(*offset, *offset + INTEGRITY_TAG.len())
        });
    let (start, _) = tags
        .next()
        .ok_or("integrity tag not found in readable load segments")?;
    if tags.next().is_some() {
        return Err("multiple integrity tags in readable load segments".into());
    }
    let end = start
        .checked_add(mem::size_of::<IntegrityBlock>())
        .filter(|&end| readable(start, end))
        .ok_or("integrity record extends beyond its load segment")?;
    Ok(start..end)
}

fn parse_elf_layout(data: &[u8]) -> Result<ElfLayout, String> {
    let ident = data.get(..16).ok_or("ELF file too small")?;
    if ident[..4] != EI_MAGIC {
        return Err("not an ELF file".into());
    }
    let is_64 = match ident[4] {
        1 => false,
        2 => true,
        _ => return Err("unsupported ELF class".into()),
    };
    let le = match ident[5] {
        1 => true,
        2 => false,
        _ => return Err("unsupported ELF byte order".into()),
    };
    let (ehsize, phentsize) = if is_64 { (64, 56) } else { (52, 32) };
    let header = data.get(..ehsize).ok_or("ELF file too small")?;
    if ident[6] != 1 || read_u32(header, 20, le) != 1 {
        return Err("unsupported ELF version".into());
    }
    if !matches!(read_u16(header, 16, le), 2 | 3) {
        return Err("unsupported ELF file type".into());
    }

    let (phoff, ehsize_offset) = if is_64 {
        (read_u64(header, 32, le), 52)
    } else {
        (u64::from(read_u32(header, 28, le)), 40)
    };
    if usize::from(read_u16(header, ehsize_offset, le)) != ehsize {
        return Err("invalid ELF header size".into());
    }
    if usize::from(read_u16(header, ehsize_offset + 2, le)) != phentsize {
        return Err("invalid program header size".into());
    }
    let phnum = read_u16(header, ehsize_offset + 4, le);
    if phnum == 0 || phnum == u16::MAX {
        return Err("invalid program header count".into());
    }
    if phoff < ehsize as u64 {
        return Err("invalid program header offset".into());
    }
    let table_size = u64::from(phnum) * phentsize as u64;
    let table = file_range(phoff, table_size, data.len())
        .ok_or("program header table extends beyond file")?;

    let mut loads = Vec::new();
    for (idx, entry) in data[table.clone()].chunks_exact(phentsize).enumerate() {
        if read_u32(entry, 0, le) != PT_LOAD {
            continue;
        }

        let (flags, offset, filesz, memsz) = if is_64 {
            (
                read_u32(entry, 4, le),
                read_u64(entry, 8, le),
                read_u64(entry, 32, le),
                read_u64(entry, 40, le),
            )
        } else {
            (
                read_u32(entry, 24, le),
                u64::from(read_u32(entry, 4, le)),
                u64::from(read_u32(entry, 16, le)),
                u64::from(read_u32(entry, 20, le)),
            )
        };
        if filesz > memsz {
            return Err(format!("load segment {idx} file size exceeds memory size"));
        }
        if filesz == 0 {
            continue;
        }
        let file = file_range(offset, filesz, data.len())
            .ok_or_else(|| format!("load segment {idx} extends beyond file"))?;
        loads.push(LoadSegment { file, flags });
    }

    let record = find_record(data, &loads)?;
    if record.start < ehsize || (record.start < table.end && record.end > table.start) {
        return Err("integrity record overlaps ELF metadata".into());
    }
    let mut exclusions = [0..ehsize, table, record.clone()];
    exclusions.sort_by_key(|range| range.start);

    let mut hash_ranges = Vec::new();
    for load in loads.iter().filter(|load| load.flags & PF_X != 0) {
        let mut pos = load.file.start;
        for cut in &exclusions {
            let start = cut.start.max(load.file.start);
            let end = cut.end.min(load.file.end);
            if start < end {
                if pos < start {
                    hash_ranges.push((pos, start - pos));
                }
                pos = pos.max(end);
            }
        }
        if pos < load.file.end {
            hash_ranges.push((pos, load.file.end - pos));
        }
    }
    if hash_ranges.is_empty() {
        return Err("no hashable data in executable load segments".into());
    }
    hash_ranges.sort_by_key(|&(offset, _)| offset);
    Ok(ElfLayout {
        record,
        hash_ranges,
    })
}

pub fn check_integrity(block: &IntegrityBlock) -> Result<(), String> {
    let exe_data =
        std::fs::read("/proc/self/exe").map_err(|e| format!("cannot read /proc/self/exe: {e}"))?;
    verify_integrity(&exe_data, block)
}

fn verify_integrity(exe_data: &[u8], block: &IntegrityBlock) -> Result<(), String> {
    if block.hmac == [PLACEHOLDER_BYTE; SHA3_512_DIGEST_SIZE] {
        return Err("integrity placeholder not patched — build incomplete".into());
    }

    let ElfLayout {
        record,
        hash_ranges: ranges,
    } = parse_elf_layout(exe_data)?;
    let (tag, payload) = exe_data[record].split_at(INTEGRITY_TAG.len());
    let (key, mac) = payload.split_at(block.key.len());
    if tag != block.tag || key != block.key || mac != block.hmac {
        return Err("integrity record on disk differs from the loaded record".into());
    }

    let code_data: Vec<u8> = ranges
        .iter()
        .flat_map(|&(off, size)| exe_data[off..off + size].iter().copied())
        .collect();
    let mut computed = hmac::hmac_sha3_512(&block.key, &code_data);

    let matches = block.hmac == computed;
    computed.zeroize();
    if matches {
        return Ok(());
    }

    let mut msg = format!(
        "computed HMAC does not match embedded value (total_bytes={}, ranges=[",
        code_data.len(),
    );
    for (i, &(off, size)) in ranges.iter().enumerate() {
        if i > 0 {
            msg.push_str(", ");
        }
        msg.push_str(&format!("0x{:x}+0x{:x}", off, size));
    }
    msg.push(']');
    Err(msg)
}

#[cfg(test)]
mod tests;
