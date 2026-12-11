# Official test vectors

| Files | Source | Notes |
|---|---|---|
| `SHA3_{224,256,384,512}ShortMsg.rsp`, `SHA3_*Monte.rsp` | NIST CAVP, [sha-3bytetestvectors.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip) (SHA-256 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`) | Verbatim, CRLF line endings kept. |
| `ShortMsgKAT_{224,256,384,512}.txt`, `LongMsgKAT_*.txt` | Keccak team, [KeccakKAT-3.zip](https://keccak.team/obsolete/KeccakKAT-3.zip) (SHA-256 `af92d22d23527a0d168a6bbe70b28c840a43bba5bcea828a6d9a5e7ad79378ce`) | Keccak with its original padding (Ethereum's keccak256). Only the entries whose `Len` is a whole number of bytes are kept: 256 of 2048 short and 65 of 513 long messages per digest size. Each kept entry is unchanged. |
| `MonteCarlo_*.txt`, `ExtremelyLongMsgKAT_*.txt` | Same zip | Verbatim. |

The NIST files are a work of the US government. The Keccak files are the
known-answer tests the Keccak team published for its round-3 SHA-3 submission.

The Monte Carlo procedures differ:

- **SHA3VS** (NIST): `MD[0] = Seed`, `MD[i] = SHA3(MD[i-1])`, with a
  checkpoint every 1000 hashes.
- **SHA-3 competition** (Keccak team): the message starts as the 128-byte
  `Seed`. After every hash it becomes `MD || Msg[..128 - |MD|]`, with a
  checkpoint every 1000 hashes.

`tests/vectors.rs` runs all of them. The 1 GiB ExtremelyLongMsgKAT tests are
`#[ignore]`d; run them with `cargo test --test vectors -- --ignored`.
