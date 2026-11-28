use crate::jent_ffi::{self, Sha3Ctx, SHA3_512_BLOCK_SIZE, SHA3_512_DIGEST_SIZE};
use zeroize::Zeroize;

const IPAD: u8 = 0x36;
const OPAD: u8 = 0x5C;

fn sha3_512(parts: &[&[u8]]) -> [u8; SHA3_512_DIGEST_SIZE] {
    let mut digest = [0; SHA3_512_DIGEST_SIZE];
    let mut ctx = Sha3Ctx::sha3_512();
    unsafe {
        for part in parts {
            jent_ffi::jent_sha3_update(&mut ctx, part.as_ptr(), part.len());
        }
        jent_ffi::jent_sha3_final(&mut ctx, digest.as_mut_ptr());
    }
    ctx.zeroize();
    digest
}

/// Compute the full 64-byte HMAC-SHA3-512 tag.
pub fn hmac_sha3_512(key: &[u8], msg: &[u8]) -> [u8; SHA3_512_DIGEST_SIZE] {
    let mut k0 = [0; SHA3_512_BLOCK_SIZE];

    if key.len() > SHA3_512_BLOCK_SIZE {
        let mut hashed_key = sha3_512(&[key]);
        k0[..SHA3_512_DIGEST_SIZE].copy_from_slice(&hashed_key);
        hashed_key.zeroize();
    } else {
        k0[..key.len()].copy_from_slice(key);
    }

    let mut i_key_pad = k0;
    for b in i_key_pad.iter_mut() {
        *b ^= IPAD;
    }

    let mut o_key_pad = [0; SHA3_512_BLOCK_SIZE];
    for (i, b) in k0.iter().enumerate() {
        o_key_pad[i] = b ^ OPAD;
    }

    let mut inner = sha3_512(&[&i_key_pad, msg]);
    let mac = sha3_512(&[&o_key_pad, &inner]);

    inner.zeroize();
    k0.zeroize();
    i_key_pad.zeroize();
    o_key_pad.zeroize();

    mac
}
