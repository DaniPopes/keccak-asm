# Equivalence proof for keccak1600-x86_64

`prove.py` proves that the `__KeccakF1600` permutation in the object cargo
builds for x86_64 (cryptogams `keccak1600-x86_64.pl` plus any patches in
`sha3-asm/patches/`) computes exactly what unpatched cryptogams computes, for
every input. CI runs it (`.github/workflows/verify.yml`) whenever the patches,
the cryptogams submodule, `build.rs` or this directory change.

## How it works

Both machine-code loops are executed symbolically, instruction by instruction,
through [sail-x86](https://github.com/shina-lab/sail-x86), a formal model of
x86-64 written in [Sail](https://github.com/rems-project/sail). The executor is
[Isla](https://github.com/rems-project/isla). The resulting formulas are compared
with the SMT solvers [Bitwuzla](https://bitwuzla.github.io) and
[Z3](https://github.com/Z3Prover/z3), which must agree.

The reference object is assembled from the submodule's perlasm with no patches.
The candidate is the `libkeccak.a` the sha3-asm build script produced. The
script checks:

1. **Everything outside the loop is identical.** This covers `KeccakF1600`,
   `SHA3_absorb`, `SHA3_squeeze`, the entry and exit of `__KeccakF1600`, and
   the `iotas` table. Instructions are compared after normalising addresses;
   data is compared byte for byte.
2. **Loop shape.** The loop is the only backward branch and ends in
   `test $0xff,%r15; jne`. It advances r15 by 8·m bytes per iteration (m rounds
   per iteration; cryptogams has m = 1). With `iotas` at its real offset
   mod 256, the reference exits after 24 iterations and the candidate after 24/m.
3. **Step proofs.** There is one per candidate iteration. Each starts from a
   fully symbolic state: every register, RFLAGS, the state A, the scratch copy T
   and the round constants. One candidate iteration must equal m reference
   iterations on every GPR except r13/r14, on RFLAGS and on all of A, T and
   `iotas`. Any memory access outside those buffers fails a model assertion.
4. **Side conditions that let the steps compose.** No loop instruction reads
   RFLAGS, and r13/r14 are written before they are read. Callers set r15 to
   `iotas` before the call. r13/r14 are dead after it: they are only pushed
   before the call and reloaded from the stack after.
5. **Negative control.** The candidate with one rotate count changed must be
   refuted (SAT). This catches a toolchain that would accept anything.

If the candidate loop is byte-identical to cryptogams, the script skips the
proof and runs only the control.

## Running locally

```sh
docker build -t keccak-verify verify     # 20-30 minutes the first time
cargo build -p sha3-asm --target x86_64-unknown-linux-gnu --message-format=json \
  | jq -r 'select(.reason == "build-script-executed" and (.package_id | test("sha3-asm"))) | .out_dir'
docker run --rm -v "$PWD:/src:ro" -w /src keccak-verify \
  python verify/prove.py --candidate <out_dir>/libkeccak.a --work /tmp/verify
```

Pass `--no-z3` to skip the Z3 cross-check. Bitwuzla answers in under a second
per step; Z3 needs about a minute.

## What you still have to trust

- **The sail-x86 model.** It must describe x86-64 correctly for the
  instructions in the loop (`mov`, `xor`, `and`, `or`, `not`, `rol`, `lea`,
  `xchg`, `test`). The patch in `sail-x86.patch` only widens the model's
  symbolic memory window from 256 bytes to 1 KiB and pins CR4 to zero.
- **Isla, Sail and the solvers**, at the versions pinned in the `Dockerfile`.
  The negative control and the two-solver agreement guard against gross failures.
- **Buffer placement.** The proof places A, T and `iotas` at fixed,
  non-overlapping addresses. The argument that the result holds for any
  non-overlapping placement is by hand: the loop only addresses memory relative
  to rdi, rsi and r15.
- **Scope.** Only the ELF object for x86_64 Linux is proved. The macOS
  (`macosx`) and Windows (`mingw64`, `masm`) flavours are generated from the
  same perlasm loop, and the test suite covers them. The AVX-512 scripts are not
  covered.
