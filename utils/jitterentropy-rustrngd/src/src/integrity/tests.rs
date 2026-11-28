use super::*;
use std::io::Write;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const RECORD_OFFSET: usize = 240;
const EXEC_END: usize = 512;
const LOAD_END: usize = 768;

fn patch_fixture(data: &[u8]) -> (Output, Vec<u8>) {
    static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "jitterentropy-integrity-{}-{}.elf",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(data).unwrap();
    }
    let output = Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/patch-integrity.py"
        ))
        .arg(&path)
        .output();
    let patched = std::fs::read(&path);
    std::fs::remove_file(&path).unwrap();
    (output.unwrap(), patched.unwrap())
}

fn put(data: &mut [u8], offset: usize, size: usize, value: u64, little_endian: bool) {
    let bytes = if little_endian {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    };
    let bytes = if little_endian {
        &bytes[..size]
    } else {
        &bytes[8 - size..]
    };
    data[offset..offset + size].copy_from_slice(bytes);
}

fn fixture(is_64: bool, little_endian: bool) -> (Vec<u8>, usize, usize) {
    let mut data = vec![0; 896];
    let (ehsize, phentsize) = if is_64 { (64, 56) } else { (52, 32) };
    let phoff = ehsize + 16;
    data[..7].copy_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        if is_64 { 2 } else { 1 },
        if little_endian { 1 } else { 2 },
        1,
    ]);
    let mut set = |offset, size, value| put(&mut data, offset, size, value, little_endian);
    set(16, 2, 3); // ET_DYN
    set(20, 4, 1); // EV_CURRENT
    if is_64 {
        set(32, 8, phoff as u64);
        set(52, 2, 64);
        set(54, 2, 56);
        set(56, 2, 2);
    } else {
        set(28, 4, phoff as u64);
        set(40, 2, 52);
        set(42, 2, 32);
        set(44, 2, 2);
    }
    for (entry, offset, end, flags) in [
        (phoff, 0, EXEC_END, 5),
        (phoff + phentsize, EXEC_END, LOAD_END, 4),
    ] {
        set(entry, 4, 1); // PT_LOAD
        if is_64 {
            set(entry + 4, 4, flags);
            set(entry + 8, 8, offset as u64);
            set(entry + 32, 8, (end - offset) as u64);
            set(entry + 40, 8, (end - offset) as u64);
        } else {
            set(entry + 4, 4, offset as u64);
            set(entry + 16, 4, (end - offset) as u64);
            set(entry + 20, 4, (end - offset) as u64);
            set(entry + 24, 4, flags);
        }
    }
    let key_offset = RECORD_OFFSET + INTEGRITY_TAG.len();
    let mac_offset = key_offset + SHA3_512_DIGEST_SIZE;
    data[RECORD_OFFSET..key_offset].copy_from_slice(&INTEGRITY_TAG);
    data[key_offset..mac_offset].fill(0xac);
    data[mac_offset..mac_offset + SHA3_512_DIGEST_SIZE].fill(PLACEHOLDER_BYTE);
    (data, phoff, phoff + 2 * phentsize)
}

#[test]
fn elf32_and_elf64_hash_ranges_match_in_both_byte_orders() {
    for is_64 in [false, true] {
        for little_endian in [false, true] {
            let (mut data, phoff, ph_end) = fixture(is_64, little_endian);
            data[800..800 + INTEGRITY_TAG.len()].copy_from_slice(&INTEGRITY_TAG);
            let record_end = RECORD_OFFSET + mem::size_of::<IntegrityBlock>();
            let layout = parse_elf_layout(&data).unwrap();
            assert_eq!(layout.record, RECORD_OFFSET..record_end);
            assert_eq!(
                layout.hash_ranges,
                [
                    (phoff - 16, 16),
                    (ph_end, RECORD_OFFSET - ph_end),
                    (record_end, EXEC_END - record_end),
                ]
            );
            let (output, mut patched) = patch_fixture(&data);
            assert!(output.status.success(), "{output:?}");

            let key_offset = RECORD_OFFSET + INTEGRITY_TAG.len();
            let mac_offset = key_offset + SHA3_512_DIGEST_SIZE;
            assert_eq!(patched[..mac_offset], data[..mac_offset]);
            assert_eq!(patched[record_end..], data[record_end..]);
            let block = IntegrityBlock {
                tag: INTEGRITY_TAG,
                key: patched[key_offset..mac_offset].try_into().unwrap(),
                hmac: patched[mac_offset..record_end].try_into().unwrap(),
            };
            assert_eq!(verify_integrity(&patched, &block), Ok(()));
            let (output, repatched) = patch_fixture(&patched);
            assert!(output.status.success(), "{output:?}");
            assert_eq!(repatched, patched);

            patched[key_offset] ^= 1;
            assert_eq!(
                verify_integrity(&patched, &block).unwrap_err(),
                "integrity record on disk differs from the loaded record"
            );
            patched[key_offset] ^= 1;
            patched[ph_end] ^= 1;
            assert!(verify_integrity(&patched, &block)
                .unwrap_err()
                .contains("computed HMAC does not match"));
        }
    }
}

#[test]
fn malformed_elf_and_ambiguous_records_are_rejected() {
    let (valid, phoff, _) = fixture(true, true);
    let mut cases = Vec::new();
    for (offset, size, value, error) in [
        (4, 1, 0, "unsupported ELF class"),
        (5, 1, 0, "unsupported ELF byte order"),
        (6, 1, 0, "unsupported ELF version"),
        (16, 2, 1, "unsupported ELF file type"),
        (20, 4, 0, "unsupported ELF version"),
        (52, 2, 63, "invalid ELF header size"),
        (54, 2, 1, "invalid program header size"),
        (56, 2, 0, "invalid program header count"),
        (56, 2, 0xffff, "invalid program header count"),
        (32, 8, 32, "invalid program header offset"),
        (32, 8, u64::MAX, "program header table extends beyond file"),
        (phoff + 40, 8, 1, "file size exceeds memory size"),
        (
            phoff + 56 + 8,
            8,
            u64::MAX,
            "load segment 1 extends beyond file",
        ),
        (
            phoff + 4,
            4,
            1,
            "integrity tag not found in readable load segments",
        ),
        (
            phoff + 4,
            4,
            4,
            "no hashable data in executable load segments",
        ),
    ] {
        let mut data = valid.clone();
        put(&mut data, offset, size, value, true);
        cases.push((data, error));
    }

    let mut duplicate = valid.clone();
    duplicate[EXEC_END..EXEC_END + INTEGRITY_TAG.len()].copy_from_slice(&INTEGRITY_TAG);
    cases.push((duplicate, "multiple integrity tags"));

    let mut short_table = valid.clone();
    short_table.truncate(phoff + 56);
    cases.push((short_table, "program header table extends beyond file"));

    let mut overlap = valid.clone();
    overlap[RECORD_OFFSET..RECORD_OFFSET + INTEGRITY_TAG.len()].fill(0);
    overlap[176..192].copy_from_slice(&INTEGRITY_TAG);
    cases.push((overlap, "integrity record overlaps ELF metadata"));

    let mut truncated = valid;
    truncated[RECORD_OFFSET..RECORD_OFFSET + INTEGRITY_TAG.len()].fill(0);
    truncated[EXEC_END - INTEGRITY_TAG.len()..EXEC_END].copy_from_slice(&INTEGRITY_TAG);
    cases.push((
        truncated,
        "integrity record extends beyond its load segment",
    ));

    for (data, error) in cases {
        assert!(
            parse_elf_layout(&data).err().unwrap().contains(error),
            "expected {error}"
        );
        let (output, unchanged) = patch_fixture(&data);
        assert!(!output.status.success(), "patcher accepted {error}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(error),
            "{output:?}"
        );
        assert_eq!(unchanged, data);
    }
}
