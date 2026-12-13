//! Ruijie V3/V4 client verification (vendor attribute 0x4d).

mod tables;

use tables::TABLE;

// Only the seed varies. These are the modified hash functions' outputs on
// the two fixed byte sequences in MiniEAP's checkV4, in array order.
const MD5: [&str; 2] = [
    "5814f36f4cefdf28fb4fe2315e6b5665",
    "05182cafce93f26a8bef6f4bc0d249c5",
];
const SHA1: [&[u8; 20]; 2] = [
    b"\x23\x75\x4c\x29\x4a\xcd\x0c\xe0\x32\x1a\xd2\x0b\xd4\xd7\xc3\x9f\x8f\x2c\x72\x64",
    b"\x79\x1b\xea\xc8\x3b\x62\x68\x4f\xa6\xda\x74\x20\x72\x76\x12\x67\x2d\x3e\x63\x98",
];
const RIPEMD: [&[u8; 16]; 2] = [
    b"\x37\x3d\x7a\x89\x1f\x12\x0d\x98\xdd\xc2\xde\xe2\xfd\x42\x89\x16",
    b"\xfe\x89\xf1\x1f\x58\x04\xb4\x0e\xf1\x60\x89\x60\x8b\x95\x7b\xee",
];
const TIGER: [&[u8; 24]; 2] = [
    b"\x49\x19\xa8\x2b\xae\xc5\xa7\xab\xad\xff\xed\x68\x75\xda\x23\x60\xb5\xf2\xb7\x79\x4a\x7f\xcc\x4a",
    b"\x7e\x42\x66\x53\xad\x4a\x59\x22\xe6\x57\x0b\x72\x0f\xaf\x45\x53\xf5\xe6\x94\x85\x0e\xee\x29\xc2",
];

fn material(seed: &[u8; 16]) -> Vec<u8> {
    let sum = i32::from(seed[0] as i8) + i32::from(seed[3] as i8);
    let (first, split, second): (&[u8], usize, &[u8]) = match sum as u32 % 5 {
        0 => {
            // The original formatter sign-extends each octet to a 32-bit
            // integer before printing hex, then uses only the first 96 bytes.
            use std::fmt::Write;
            let mut text = String::with_capacity(192);
            for (parity, digest) in MD5.iter().enumerate() {
                text.push_str(digest);
                for &b in seed.iter().skip(parity).step_by(2) {
                    write!(text, "{:02x}", i32::from(b as i8)).expect("write to String");
                }
            }
            text.truncate(96);
            return text.into_bytes();
        }
        1 => (SHA1[1], 6, SHA1[0]),
        2 => (SHA1[1], 6, RIPEMD[0]),
        3 => (TIGER[0], 10, RIPEMD[1]),
        _ => (TIGER[1], 8, SHA1[0]),
    };
    [first, &seed[..split], second, &seed[split..]].concat()
}

const ROUND: [u64; 10] = [
    0x1823c6e887b8014f,
    0x36a6d2f5796f9152,
    0x60bc9b8ea30c7b35,
    0x1de0d7c22e4bfe57,
    0x157737e59ff04ada,
    0x58c9290ab1a06b85,
    0xbd5d10f4cb3e0567,
    0xe427418ba77d95d8,
    0xfbee7c66dd17479e,
    0xca2dbf07ad5a8333,
];

type Block = [u64; 8];

fn transform(input: Block) -> Block {
    std::array::from_fn(|column| {
        TABLE.iter().enumerate().fold(0, |word, (row, table)| {
            let b = input[(column + 8 - row) % 8].to_be_bytes()[row];
            word ^ table[usize::from(b)]
        })
    })
}

pub(super) fn digest(seed: &[u8; 16]) -> String {
    let mut data = material(seed);
    let bits = (data.len() as u64) * 8;
    data.push(0x80);
    data.resize((data.len() + 32).next_multiple_of(64) - 8, 0);
    data.extend(bits.to_be_bytes());
    let mut hash: Block = [0, 3, 5, 2, 1, 7, 4, 6];
    for block in data.as_chunks::<64>().0 {
        let mut key = hash;
        for (word, bytes) in hash.iter_mut().zip(block.as_chunks::<8>().0) {
            *word ^= u64::from_be_bytes(*bytes);
        }
        let mut state = hash;
        for constant in ROUND {
            key = transform(key);
            key[0] ^= constant;
            state = transform(state);
            for (i, word) in state.iter_mut().enumerate() {
                *word = (*word ^ key[i]).wrapping_add(u64::from(matches!(i, 2 | 5 | 6)));
            }
        }
        for (word, value) in hash.iter_mut().zip(state) {
            *word ^= value;
        }
    }
    hex::encode(hash.map(u64::to_be_bytes).as_flattened())
}

#[cfg(test)]
mod tests {
    use super::digest;
    use md5::{Digest, Md5};

    #[test]
    fn matches_minieap_across_all_selectors_and_signed_octets() {
        // Reference results from MiniEAP 983fd4a. Hash the concatenated
        // ASCII outputs to keep the 256-vector fixture small.
        let mut results = Md5::new();
        for n in 0..=u8::MAX {
            let seed = std::array::from_fn(|i| n.wrapping_add((i * 31) as u8));
            results.update(digest(&seed));
        }
        assert_eq!(
            hex::encode(results.finalize()),
            "78bbbee5b5b8694eeba552ea0bb50762"
        );
    }
}
