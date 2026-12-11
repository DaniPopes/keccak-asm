//! Official test vectors, checked against every hasher this crate exports.
//!
//! - SHA3-224/256/384/512: NIST CAVP SHA3VS byte-oriented vectors (ShortMsg and Monte Carlo).
//! - Keccak-224/256/384/512 (original padding, as in Ethereum's keccak256): the Keccak team's
//!   round-3 known-answer tests (ShortMsgKAT, LongMsgKAT, MonteCarlo and ExtremelyLongMsgKAT).
//!
//! See `tests/data/kat/README.md` for where each file comes from.

use digest::Digest;

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// The `key = value` lines of a vector file, in order.
fn fields(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.trim(), v.trim()))
}

/// `(message, digest)` pairs from a file of `Len` (bits), `Msg`, `MD` triples.
fn known_answers(text: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (mut len, mut msg, mut out) = (None, None, Vec::new());
    for (k, v) in fields(text) {
        match k {
            "Len" => len = Some(v.parse::<usize>().unwrap()),
            "Msg" => msg = Some(hex(v)),
            "MD" => {
                let len = len.take().expect("Len before MD");
                assert_eq!(len % 8, 0, "only whole-byte messages are supported");
                let mut msg = msg.take().expect("Msg before MD");
                // A zero-length message is written as `Msg = 00`.
                msg.truncate(len / 8);
                out.push((msg, hex(v)));
            }
            _ => {}
        }
    }
    out
}

fn check_known_answers<D: Digest>(text: &str, min_entries: usize) {
    let name = core::any::type_name::<D>();
    let kats = known_answers(text);
    assert!(kats.len() >= min_entries, "{name}: parsed only {} entries", kats.len());
    for (i, (msg, md)) in kats.iter().enumerate() {
        assert_eq!(D::digest(msg).as_slice(), md, "{name} entry {i} (length {})", msg.len());
        // Byte-at-a-time and odd-sized updates exercise the buffering around the absorb.
        for chunk in [1, 7, 100] {
            let mut d = D::new();
            for c in msg.chunks(chunk) {
                d.update(c);
            }
            assert_eq!(d.finalize().as_slice(), md, "{name} entry {i} in {chunk}-byte chunks");
        }
    }
}

fn seed_and_checkpoints(text: &str) -> (Vec<u8>, Vec<Vec<u8>>) {
    let seed = fields(text).find(|(k, _)| *k == "Seed").map(|(_, v)| hex(v)).unwrap();
    let mds: Vec<_> = fields(text).filter(|(k, _)| *k == "MD").map(|(_, v)| hex(v)).collect();
    assert_eq!(mds.len(), 100);
    (seed, mds)
}

/// SHA3VS Monte Carlo test: MD[0] = Seed, MD[i] = SHA3(MD[i-1]), a checkpoint every 1000.
fn check_sha3_monte<D: Digest>(text: &str) {
    let (mut md, checkpoints) = seed_and_checkpoints(text);
    for (j, expected) in checkpoints.iter().enumerate() {
        for _ in 0..1000 {
            md = D::digest(&md).to_vec();
        }
        assert_eq!(&md, expected, "{} checkpoint {j}", core::any::type_name::<D>());
    }
}

/// SHA-3 competition Monte Carlo test: after every hash the 128-byte message
/// becomes MD || Msg[..128 - |MD|]; a checkpoint every 1000.
fn check_keccak_monte<D: Digest>(text: &str) {
    let (mut msg, checkpoints) = seed_and_checkpoints(text);
    assert_eq!(msg.len(), 128);
    for (j, expected) in checkpoints.iter().enumerate() {
        let mut md = Vec::new();
        for _ in 0..1000 {
            md = D::digest(&msg).to_vec();
            msg.truncate(128 - md.len());
            msg.splice(0..0, md.iter().copied());
        }
        assert_eq!(&md, expected, "{} checkpoint {j}", core::any::type_name::<D>());
    }
}

/// `Text` repeated `Repeat` times (1 GiB).
fn check_extremely_long<D: Digest>(text: &str) {
    let get = |key: &str| fields(text).find(|(k, _)| *k == key).unwrap().1;
    let unit = get("Text").as_bytes();
    let repeat: usize = get("Repeat").parse().unwrap();
    let per_block = 1 << 14;
    assert_eq!(repeat % per_block, 0);
    let block = unit.repeat(per_block);
    let mut d = D::new();
    for _ in 0..repeat / per_block {
        d.update(&block);
    }
    assert_eq!(d.finalize().as_slice(), hex(get("MD")));
}

macro_rules! sha3_vectors {
    ($($name:ident: $d:ty, $bits:literal;)*) => {$(
        mod $name {
            use super::*;

            #[test]
            fn short_msg() {
                check_known_answers::<$d>(include_str!(concat!("data/kat/SHA3_", $bits, "ShortMsg.rsp")), 64);
            }

            #[test]
            fn monte_carlo() {
                check_sha3_monte::<$d>(include_str!(concat!("data/kat/SHA3_", $bits, "Monte.rsp")));
            }
        }
    )*};
}

macro_rules! keccak_vectors {
    ($($name:ident: $d:ty, $bits:literal;)*) => {$(
        mod $name {
            use super::*;

            #[test]
            fn short_msg() {
                check_known_answers::<$d>(include_str!(concat!("data/kat/ShortMsgKAT_", $bits, ".txt")), 256);
            }

            #[test]
            fn long_msg() {
                check_known_answers::<$d>(include_str!(concat!("data/kat/LongMsgKAT_", $bits, ".txt")), 65);
            }

            #[test]
            fn monte_carlo() {
                check_keccak_monte::<$d>(include_str!(concat!("data/kat/MonteCarlo_", $bits, ".txt")));
            }

            #[test]
            #[ignore = "hashes 1 GiB; run with --ignored"]
            fn extremely_long_msg() {
                check_extremely_long::<$d>(include_str!(concat!("data/kat/ExtremelyLongMsgKAT_", $bits, ".txt")));
            }
        }
    )*};
}

sha3_vectors! {
    sha3_224: keccak_asm::Sha3_224, "224";
    sha3_256: keccak_asm::Sha3_256, "256";
    sha3_384: keccak_asm::Sha3_384, "384";
    sha3_512: keccak_asm::Sha3_512, "512";
}

keccak_vectors! {
    keccak_224: keccak_asm::Keccak224, "224";
    keccak_256: keccak_asm::Keccak256, "256";
    keccak_384: keccak_asm::Keccak384, "384";
    keccak_512: keccak_asm::Keccak512, "512";
}
