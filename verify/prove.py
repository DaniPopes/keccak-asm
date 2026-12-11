#!/usr/bin/env python3
"""Prove that the built keccak1600-x86_64 __KeccakF1600 computes the same as
unpatched cryptogams, by symbolic execution of both machine-code loops
through the sail-x86 model (Isla) and SMT solving (Bitwuzla, then Z3).

Inputs are two object files: the reference, assembled here from the
cryptogams submodule's perlasm with no patches, and the candidate, the object
cargo actually built (the libkeccak.a the sha3-asm build script produced).

What is checked:

1. Everything in .text except __KeccakF1600's loop is identical between the
   two objects: KeccakF1600, SHA3_absorb, SHA3_squeeze, __KeccakF1600's entry
   and exit, and the iotas table (instructions compared after normalising
   addresses and PC-relative displacements; data compared byte for byte).
2. Loop shape: the loop is the one backward branch in __KeccakF1600, ends in
   'test $0xff,%r15; jne', and advances r15 by 8*m bytes per iteration
   (m rounds per iteration; cryptogams has m = 1). With r15 starting at iotas
   (whose address mod 256 is read from the object), the reference loop exits
   after 24 iterations and the candidate after 24/m.
3. Step proofs, one per candidate iteration k = 0 .. 24/m-1: from a fully
   symbolic state (all registers, RFLAGS, the 25-lane state A, the scratch
   copy T and the iotas table are symbolic; rdi/rsi point into A/T as the
   caller sets them, swapped after odd rounds; r15 = iotas + 8*m*k), one
   candidate iteration plus its 'test' equals m reference iterations, each
   followed by its 'test', on every GPR except r13/r14, on RFLAGS and on all
   of A, T and iotas. Any memory access outside those three buffers fails
   the model's assertion, so the proof also shows the loop touches nothing
   else. UNSAT from the solver means equal for every input.
4. Side conditions that make the steps compose: in both loop bodies r13 and
   r14 are written before they are read and no instruction reads RFLAGS; in
   every function that calls __KeccakF1600, r15 is set to iotas before the
   call, and r13/r14 are only pushed before the first call and only reloaded
   after it, so their (different) values at loop exit are dead.
5. Negative control: the candidate loop with one rotate count changed must
   be refuted (SAT) on step 0, so a broken toolchain that answers UNSAT for
   everything fails the job.

Composition of 3 under 2 and 4 gives: candidate __KeccakF1600 == reference
__KeccakF1600 on all live outputs, for every input, under the sail-x86 model.
"""

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SAIL_X86 = Path(os.environ.get("SAIL_X86", "/opt/sail-x86"))
sys.path.insert(0, str(SAIL_X86 / "verify"))
import prove_candidates as pc  # noqa: E402  (sail-x86's Isla and SMT helpers)

FUNC = "__KeccakF1600"
IOTAS = "iotas"
ROUNDS = 24
REF_SCRIPT = "sha3-asm/cryptogams/x86_64/keccak1600-x86_64.pl"
SYMBOL_PREFIX = "KECCAK_ASM_"  # build.rs renames SHA3_absorb/SHA3_squeeze

# Symbolic memory window of the patched model: 1 KiB at 0x7000.
A_BASE, T_BASE, IOTA_PAGE = 0x7000, 0x7100, 0x7200
OUT_GPRS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15]  # all but r13, r14
DEAD = ("r13", "r14")
FLAG_READERS = re.compile(r"^(adc|adcx|adox|sbb|cmov|set|j|rcl|rcr|pushf|lahf|into|loop)")
NOP = re.compile(r"^(nop|xchg %ax,%ax|data16|cs nop|ds nop)")
TEST = "test $0xff,%r15"


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw).stdout


# ---------------------------------------------------------------------------
# Objects
# ---------------------------------------------------------------------------

class Insn:
    def __init__(self, addr, raw, text):
        self.addr, self.raw, self.text = addr, raw, text
        self.relocs = []
        self.mnem = text.split()[0] if text else ""

    def __repr__(self):
        return f"{self.addr:x}: {self.text}"


class Obj:
    def __init__(self, path):
        self.path = path
        self.syms = {}  # name -> (addr, size, kind, binding)
        for line in run(["objdump", "-t", str(path)]).splitlines():
            m = re.match(r"^([0-9a-f]+) (.)(.{6}) (\S+)\s+([0-9a-f]+) (\S+)$", line)
            if m and m.group(4) == ".text":
                kind = {"F": "func", "O": "object"}.get(m.group(3).strip()[-1:], "")
                name = m.group(6).replace(SYMBOL_PREFIX, "")
                self.syms[name] = (int(m.group(1), 16), int(m.group(5), 16), kind, m.group(2))
        sec = [l for l in run(["readelf", "-SW", str(path)]).splitlines() if " .text " in l]
        assert len(sec) == 1, sec
        self.text_align = int(sec[0].split()[-1])
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "text.bin"
            run(["objcopy", "-O", "binary", "--only-section=.text", str(path), str(out)])
            self.text = out.read_bytes()
        self.funcs = {}
        cur = None
        dis = run(["objdump", "-dr", "-w", "--insn-width=15", str(path)]).replace(SYMBOL_PREFIX, "")
        for line in dis.splitlines():
            m = re.match(r"^[0-9a-f]+ <(\S+)>:$", line)
            if m:
                cur = self.funcs.setdefault(m.group(1), [])
                continue
            m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
            if m and cur is not None:
                cur.append(Insn(int(m.group(1), 16), bytes.fromhex(m.group(2).replace(" ", "")),
                                re.sub(r"\s+", " ", m.group(3)).strip()))
                continue
            m = re.match(r"^\s*([0-9a-f]+): (R_X86_64_\S+)\s+(\S+)$", line)
            if m and cur:
                cur[-1].relocs.append((m.group(2), m.group(3)))

    def data(self, name):
        addr, size, _, _ = self.syms[name]
        return self.text[addr:addr + size]


def candidate_object(path, work):
    """The one object in an archive (or the object itself) that defines FUNC."""
    path = Path(path)
    if path.suffix != ".a":
        return path
    d = work / "candidate"
    d.mkdir(parents=True, exist_ok=True)
    run(["ar", "x", str(path.resolve())], cwd=d)
    hits = [o for o in sorted(d.glob("*.o")) if re.search(rf" {FUNC}$", run(["nm", str(o)]), re.M)]
    assert len(hits) == 1, f"expected one object defining {FUNC} in {path}, found {hits}"
    return hits[0]


def reference_object(repo, work):
    s, o = work / "reference.s", work / "reference.o"
    run(["perl", str(repo / REF_SCRIPT), "elf", str(s)], cwd=repo)
    run(["as", "--64", "-o", str(o), str(s)])
    return o


# ---------------------------------------------------------------------------
# Structure and side conditions
# ---------------------------------------------------------------------------

def branch_target(insn):
    m = re.match(r"^j\w+ ([0-9a-f]+) <", insn.text)
    return int(m.group(1), 16) if m else None


def split_loop(obj):
    insns = obj.funcs[FUNC]
    back = [i for i in insns if (t := branch_target(i)) is not None and t < i.addr]
    assert len(back) == 1 and back[0].mnem in ("jne", "jnz"), back
    jne, start = back[0], branch_target(back[0])
    body = [i for i in insns if start <= i.addr < jne.addr]
    assert body and body[-1].text == TEST, f"loop must end in '{TEST}', got {body[-1:]}"
    assert all(branch_target(i) is None for i in body), "branch inside the loop body"
    return body[:-1], body[-1], jne


def r15_advance(body):
    total = 0
    for i in body:
        m = re.match(r"^lea (-?0x[0-9a-f]+)?\(%r15\),%r15$", i.text)
        if m:
            total += int(m.group(1) or "0", 16)
        else:
            assert not re.search(r",%r15[dwb]?$", i.text) or i.mnem in ("test", "cmp", "bt"), \
                f"unsupported write to r15 in the loop: {i}"
    return total


def normalise(insn):
    t = re.sub(r"-?0x[0-9a-f]+\(%rip\)", "X(%rip)", insn.text)
    t = re.sub(r"# [0-9a-f]+ <", "# <", t)
    t = re.sub(r"^(j\w+|call|jmp) [0-9a-f]+ <", r"\1 <", t)
    t = re.sub(r" [0-9a-f]+: (R_X86_64_)", r" \1", t)  # inline relocation (objdump -w)
    return (t, tuple(insn.relocs))


def listing(obj, skip, loop):
    """Normalised instruction listing of every function, minus addresses in skip;
    a jump to the loop start (which the loop's alignment may move) reads <loop>.
    Alignment padding after a function's declared size is left out."""
    out = []
    for name, insns in obj.funcs.items():
        addr, size, kind, _ = obj.syms[name]
        if kind != "func":
            continue
        for i in insns:
            if i.addr >= addr + size or i.addr in skip or NOP.match(i.text):
                continue
            t, relocs = normalise(i)
            if name == FUNC and branch_target(i) == loop:
                t = f"{i.mnem} <loop>"
            out.append((name, t, relocs))
    return out


def operands(text):
    parts = text.split("#")[0].strip().split(None, 1)
    if len(parts) < 2:
        return []
    ops, depth, cur = [], 0, ""
    for ch in parts[1]:
        if ch == "," and depth == 0:
            ops.append(cur)
            cur = ""
            continue
        depth += (ch == "(") - (ch == ")")
        cur += ch
    return ops + [cur]


def mentions(op, reg):
    return re.search(rf"%{reg}[dwb]?\b", op) is not None


def is_reg(op):
    return op.strip().startswith("%")


def check_body(name, body):
    for i in body:
        assert not FLAG_READERS.match(i.mnem), f"{name}: reads RFLAGS: {i}"
    for reg in DEAD:
        for i in body:
            ops = operands(i.text)
            hit = [k for k, o in enumerate(ops) if mentions(o, reg)]
            if hit:
                pure = i.mnem in ("mov", "lea") and hit == [len(ops) - 1] and is_reg(ops[-1])
                assert pure, f"{name}: {reg} read before written: {i}"
                break
    print(f"  {name} loop: no RFLAGS reads; r13/r14 written before read")


def check_callers(obj):
    assert obj.syms[FUNC][3] == "l", f"{FUNC} must be a local symbol"
    callers = 0
    for name, insns in obj.funcs.items():
        calls = [i for i in insns if i.mnem == "call" and f"<{FUNC}>" in i.text]
        if not calls:
            continue
        callers += 1
        first = calls[0].addr
        targets = [t for i in insns if (t := branch_target(i)) is not None]
        for i in insns:
            ops = operands(i.text)
            for reg in DEAD:
                if not any(mentions(o, reg) for o in ops):
                    continue
                if i.mnem == "push" and i.addr < first:
                    assert all(t > i.addr for t in targets), f"{name}: branch back over {i}"
                    continue
                pure = (i.mnem == "mov" and i.addr > first and is_reg(ops[-1])
                        and mentions(ops[-1], reg) and not mentions(ops[0], reg))
                assert pure, f"{name}: {reg} may be live across the call to {FUNC}: {i}"
        lea = [i for i in insns if re.match(r"^lea \S*\(%rip\),%r15 # [0-9a-f]+ <iotas>", i.text)]
        assert lea and lea[0].addr < first, f"{name}: r15 not set to {IOTAS} before the call"
    assert callers, f"no callers of {FUNC}"
    print(f"  {callers} callers of {FUNC}: r15 = {IOTAS} before the call, r13/r14 dead after it")


# ---------------------------------------------------------------------------
# Proof
# ---------------------------------------------------------------------------

def gen_test(name, insns, rdi, rsi, r15):
    outs = " @ ".join([f"GPR[{i}]" for i in OUT_GPRS] + ["read_rflags()", "mem_window"])
    width = 64 * len(OUT_GPRS) + 64 + 8192
    out = []
    chunks = [insns[i:i + 20] for i in range(0, len(insns), 20)]
    for ci, ch in enumerate(chunks):
        lines = [f"val {name}_c{ci} : unit -> unit", f"function {name}_c{ci}() = {{"]
        lines += [f"  setup_and_exec({pc.sail_literal(raw)});  // {text}" for raw, text in ch]
        lines += ["  ()", "}"]
        out.append("\n".join(lines))
    lines = [f"val {name} : unit -> bits({width})", f"function {name}() = {{",
             "  enable_features_all();", "  system_state = SysRunning;",
             f"  GPR[7] = 0x{rdi:016x};", f"  GPR[6] = 0x{rsi:016x};", f"  GPR[15] = 0x{r15:016x};"]
    lines += [f"  {name}_c{ci}();" for ci in range(len(chunks))]
    lines += ["  " + outs, "}"]
    out.append("\n".join(lines))
    return "\n\n".join(out)


def compile_ir(tests, names, work):
    path = work / "tests.sail"
    path.write_text("\n\n".join(tests) + "\n")
    model = SAIL_X86 / "model"
    files = [l.strip().rstrip(",").strip() for l in (model / "x86.sail_project").read_text().splitlines()]
    cmd = [str(pc.SAIL_EXE), "--plugin", str(pc.ISLA_PLUGIN), "--isla", "-D", "ISLA",
           "-splice", str(SAIL_X86 / "verify/splice_ours.sail"), "-splice", str(path)]
    for n in names:
        cmd += ["--isla-preserve", n]
    cmd += ["-o", str(work / "k")] + [f for f in files if f.endswith(".sail")]
    t0 = time.time()
    r = subprocess.run(cmd, cwd=str(model), env=pc.opam_env(), capture_output=True, text=True)
    if r.returncode:
        sys.exit("sail failed:\n" + r.stderr[-4000:])
    print(f"  model + {len(names)} test functions compiled to Isla IR in {time.time() - t0:.0f}s")
    return work / "k.ir"


def isla(ir, name, work):
    trace = work / f"{name}.trace"
    with open(trace, "w") as out, open(work / f"{name}.err", "w") as err:
        r = subprocess.run([str(pc.ISLA_EXE), name, "--arch", str(ir), "--config",
                            str(SAIL_X86 / "verify/x86_config_ours.toml"), "--traces",
                            "--simplify-registers", "--timeout", "20000"], stdout=out, stderr=err)
    paths = pc.trace_paths(trace)
    if r.returncode or paths != 1:
        sys.exit(f"isla {name}: exit {r.returncode}, {paths} paths (want 1); see {work / (name + '.err')}")


BITWUZLA = """
import sys
from bitwuzla import Option, Options, Parser, TermManager
tm = TermManager(); o = Options(); o.set(Option.PRODUCE_MODELS, False)
Parser(tm, o).parse(sys.argv[1])
"""


def solve(query, solver, timeout):
    text = query.read_text().replace("(get-model)", "")
    if solver == "bitwuzla":
        path = query.with_suffix(".bitwuzla.smt2")
        path.write_text(text)
        cmd = [sys.executable, "-c", BITWUZLA, str(path)]
    else:
        path = query.with_suffix(".z3.smt2")
        path.write_text(text.replace("(check-sat)", "(check-sat-using (then simplify smt))"))
        cmd = ["z3", f"-T:{timeout}", str(path)]
    t0 = time.time()
    r = subprocess.run(cmd, capture_output=True, text=True)
    first = r.stdout.strip().split("\n")[0]
    return first or f"error: {r.stderr.strip()[-300:]}", time.time() - t0


def mutate(body):
    """The loop with the count of its first rotate-by-immediate changed (imm8 is the last byte)."""
    out = list(body)
    for k, i in enumerate(out):
        if re.match(r"^rol \$0x[0-9a-f]+,%r", i.text):
            out[k] = Insn(i.addr, i.raw[:-1] + bytes([(i.raw[-1] + 1) & 63]), i.text + " (mutated)")
            return out, i
    sys.exit("no rotate-by-immediate in the candidate loop to mutate")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--candidate", required=True, help="object or libkeccak.a built by cargo")
    ap.add_argument("--repo", default=".", help="keccak-asm checkout (for the cryptogams submodule)")
    ap.add_argument("--work", help="working directory (default: a new temporary one)")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--no-z3", action="store_true", help="skip the Z3 cross-check")
    ap.add_argument("--z3-timeout", type=int, default=3600)
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    work = Path(args.work or tempfile.mkdtemp(prefix="keccak-verify-")).resolve()
    work.mkdir(parents=True, exist_ok=True)
    print(f"work directory: {work}")

    print("1. objects")
    ref = Obj(reference_object(repo, work))
    cand = Obj(candidate_object(args.candidate, work))
    print(f"  reference: {ref.path}\n  candidate: {cand.path}")

    print("2. structure")
    r_body, r_test, r_jne = split_loop(ref)
    c_body, c_test, c_jne = split_loop(cand)
    lr = listing(ref, {i.addr for i in r_body + [r_test, r_jne]}, r_body[0].addr)
    lc = listing(cand, {i.addr for i in c_body + [c_test, c_jne]}, c_body[0].addr)
    if lr != lc:
        n = min(len(lr), len(lc))
        d = next((k for k in range(n) if lr[k] != lc[k]), n)
        sys.exit(f"code outside the {FUNC} loop differs:\n  reference: {lr[d:d + 3]}\n  candidate: {lc[d:d + 3]}")
    objects = [n for n, s in ref.syms.items() if s[2] == "object"]
    for name in objects:
        assert ref.data(name) == cand.data(name), f"data {name} differs"
    print(f"  outside the {FUNC} loop: {len(lr)} instructions identical; data {objects} byte for byte")
    check_callers(ref)
    assert ref.text_align >= 256 and cand.text_align >= 256, ".text must be 256-byte aligned"
    iota_lo = cand.syms[IOTAS][0] % 256
    assert iota_lo == ref.syms[IOTAS][0] % 256, "iotas placement differs mod 256"
    adv_r, adv_c = r15_advance(r_body), r15_advance(c_body)
    assert adv_r == 8, f"reference loop advances r15 by {adv_r}, expected 8"
    assert adv_c > 0 and adv_c % 8 == 0 and ROUNDS % (adv_c // 8) == 0, f"candidate advances r15 by {adv_c}"
    m = adv_c // 8

    def exits(step):
        return next(k for k in range(1, 1000) if (iota_lo + step * k) % 256 == 0)

    assert exits(8) == ROUNDS, f"reference loop exits after {exits(8)} iterations"
    assert exits(adv_c) == ROUNDS // m, f"candidate loop exits after {exits(adv_c)} iterations"
    print(f"  iotas at 0x{iota_lo:02x} mod 256: reference exits after {ROUNDS} iterations, "
          f"candidate ({m} rounds per iteration) after {ROUNDS // m}")
    check_body("reference", r_body)
    check_body("candidate", c_body)

    test = [(r_test.raw, r_test.text)]
    ref_iter = [(i.raw, i.text) for i in r_body] + test
    cand_iter = [(i.raw, i.text) for i in c_body] + [(c_test.raw, c_test.text)]
    unchanged = m == 1 and ref_iter == cand_iter
    steps = [] if unchanged else list(range(ROUNDS // m))
    if unchanged:
        print("  candidate loop is byte-identical to cryptogams: nothing to prove, running the control only")

    def state(k):
        rounds = m * k
        a, t = A_BASE + 100, T_BASE + 100
        rdi, rsi = (a, t) if rounds % 2 == 0 else (t, a)
        return rdi, rsi, IOTA_PAGE + iota_lo + 8 * rounds

    mutated, site = mutate(c_body)
    bad_iter = [(i.raw, i.text) for i in mutated] + [(c_test.raw, c_test.text)]
    tests, names = [], []
    for k in steps:
        for tag, ins in (("a", ref_iter * m), ("b", cand_iter)):
            names.append(f"step{k:02d}_{tag}")
            tests.append(gen_test(names[-1], ins, *state(k)))
    for tag, ins in (("a", ref_iter * m), ("b", bad_iter)):
        names.append(f"control_{tag}")
        tests.append(gen_test(names[-1], ins, *state(0)))

    print(f"3. proof: {len(steps)} steps + negative control (mutating '{site.text}' at +0x{site.addr:x})")
    ir = compile_ir(tests, names, work)
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        list(ex.map(lambda n: isla(ir, n, work), names))
    print(f"  {len(names)} symbolic executions in {time.time() - t0:.0f}s, one path each")
    queries = {}
    for stem in [f"step{k:02d}" for k in steps] + ["control"]:
        q = work / f"{stem}.smt2"
        q.write_text(pc.build_query(str(work / f"{stem}_a.trace"), str(work / f"{stem}_b.trace"), stem))
        queries[stem] = q

    solvers = ["bitwuzla"] + ([] if args.no_z3 else ["z3"])
    jobs = [(stem, s) for s in solvers for stem in queries]
    failed = False
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        for (stem, s), (verdict, dt) in zip(jobs, ex.map(lambda j: solve(queries[j[0]], j[1], args.z3_timeout), jobs)):
            want = "sat" if stem == "control" else "unsat"
            failed |= verdict != want
            print(f"  {stem:8s} {s:9s} {verdict:6s} {dt:7.1f}s  {'ok' if verdict == want else 'FAIL, want ' + want}")
    if failed:
        sys.exit("verification FAILED")
    print(f"verified: candidate {FUNC} is equivalent to cryptogams under the sail-x86 model" if steps
          else "verified: loop unchanged from cryptogams; the toolchain refutes the mutant")


if __name__ == "__main__":
    main()
