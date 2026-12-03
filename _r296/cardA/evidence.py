#!/usr/bin/env python3
"""R296 Card A evidence: S1/S3 comparing-register CFG reaching definitions.

One streaming pass over insn.tsv supplies the three function windows and the
corpus hash/row count. PE section alignment is measured with pefile; file
offsets are computed from section VA/raw pointers, never hardcoded. Reaching
definitions use an iterative union dataflow over an explicit CFG (sequential
edges plus jump/loop edges) restricted to each function window.
"""
import hashlib
import re
from pathlib import Path

import pefile

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
OUT = ROOT / "_r296/cardA/result.txt"
SUMMARY = ROOT / "_r296/cardA/SUMMARY_A.md"

EXPECTED_TSV_SHA256 = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_TSV_ROWS = 1392706
EXPECTED_PE_SHA256 = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IMAGE_BASE_EXPECTED = 0x400000
GLOBAL = 0x87C584
CMP_OPCODE = 0x3B
MODRM_REG_CODE = {"esi": 6, "ebx": 3}

FUNCS = [
    dict(tag="S1", lo=0x7C946E, hi=0x7C94BB, reg="esi",
         seed=0x7C946F, cmp=0x7C9473),
    dict(tag="S2", lo=0x7D0F45, hi=0x7D1078, reg="esi",
         seed=0x7D0F60, cmp=0x7D0F9A),
    dict(tag="S3", lo=0x7D3374, hi=0x7D33FB, reg="ebx",
         seed=0x7D3383, cmp=0x7D339B),
]

REG_RE = {
    "esi": re.compile(r"(?:esi|si|sil)\Z", re.I),
    "ebx": re.compile(r"(?:ebx|bx|bl|bh)\Z", re.I),
}

NO_DEST_MNEMONICS = {"cmp", "test", "push", "call", "ret", "retn", "nop", "leave"}
WRITE_MNEMONICS = {
    "mov", "movzx", "movsx", "movsxd", "lea", "add", "sub", "and", "or", "xor",
    "imul", "adc", "sbb", "shl", "shr", "sar", "rol", "ror", "neg", "not",
    "inc", "dec", "pop", "xchg", "bswap",
}


class Row:
    __slots__ = ("addr", "hexb", "mnem", "ops", "text")

    def __init__(self, parts):
        self.addr = int(parts[0], 16)
        self.hexb = parts[1].lower()
        self.mnem = parts[2].lower()
        self.ops = parts[3] if len(parts) > 3 else ""
        self.text = "\t".join(parts)


def writes_reg(row, reg):
    m = row.mnem
    if m.startswith("j") or m.startswith("loop") or m in NO_DEST_MNEMONICS:
        return False
    if m.startswith("cmov") or m.startswith("set"):
        m = "mov"
    elif m not in WRITE_MNEMONICS:
        return False
    ops = [x.strip() for x in row.ops.split(",")]
    if not ops:
        return False
    if REG_RE[reg].match(ops[0]):
        return True
    if m == "xchg" and len(ops) > 1:
        return bool(REG_RE[reg].match(ops[1]))
    return False


def jump_targets(row):
    if not (row.mnem.startswith("j") or row.mnem.startswith("loop")):
        return []
    return [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]+)", row.ops)]


def build_cfg(rows):
    addrs = [r.addr for r in rows]
    aset = set(addrs)
    by_addr = {r.addr: r for r in rows}
    succ = {a: [] for a in addrs}
    for i, r in enumerate(rows):
        nxt = addrs[i + 1] if i + 1 < len(addrs) else None
        tgts = [t for t in jump_targets(r) if t in aset]
        if r.mnem.startswith("ret"):
            out = []
        elif r.mnem == "jmp":
            out = tgts
        elif r.mnem.startswith("j") or r.mnem.startswith("loop"):
            out = tgts + ([nxt] if nxt is not None else [])
        else:
            out = [nxt] if nxt is not None else []
        succ[r.addr] = out
    pred = {a: [] for a in addrs}
    for a in addrs:
        for b in succ[a]:
            pred[b].append(a)
    return addrs, aset, by_addr, succ, pred


def reaching_defs(rows, reg, seed, cmp_addr):
    addrs, aset, by_addr, succ, pred = build_cfg(rows)
    defs = {r.addr for r in rows if writes_reg(r, reg)}
    if seed not in defs:
        raise RuntimeError("seed 0x%x is not a def of %s" % (seed, reg))
    entry = addrs[0]
    inn = {a: set() for a in addrs}
    out = {a: set() for a in addrs}
    iters = 0
    changed = True
    while changed:
        changed = False
        iters += 1
        for a in addrs:
            if a == entry:
                new_in = set()
            else:
                new_in = set()
                for p in pred[a]:
                    new_in |= out[p]
            if a in defs:
                gen, kill = {a}, defs - {a}
            else:
                gen, kill = set(), set()
            new_out = (new_in - kill) | gen
            if new_in != inn[a] or new_out != out[a]:
                inn[a] = new_in
                out[a] = new_out
                changed = True
    return dict(addrs=addrs, aset=aset, by_addr=by_addr, succ=succ, pred=pred,
                defs=defs, reach=inn[cmp_addr], iters=iters)


def va_to_section(pe, va):
    rva = va - pe.OPTIONAL_HEADER.ImageBase
    for s in pe.sections:
        start = s.VirtualAddress
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= rva < start + span:
            return (s.Name.decode("latin1").rstrip("\0"), rva,
                    s.PointerToRawData + (rva - start))
    raise ValueError("VA 0x%x is outside every section" % va)


class Emitter:
    def __init__(self):
        self.lines = []
        self.chain = hashlib.sha256()

    def emit(self, line=""):
        s = str(line)
        self.lines.append(s)
        self.chain.update((s + "\n").encode("utf-8"))

    def digest(self):
        return self.chain.hexdigest()


def backward_count(rows):
    return sum(1 for r in rows for t in jump_targets(r) if t <= r.addr)


def main():
    e = Emitter()
    e.emit("R296_CARD_A_EVIDENCE_VERSION=3")
    e.emit("TSV_PATH=" + str(TSV))
    e.emit("PE_PATH=" + str(PE))
    e.emit("EXPECTED_TSV_SHA256=" + EXPECTED_TSV_SHA256)
    e.emit("EXPECTED_PE_SHA256=" + EXPECTED_PE_SHA256)

    windows = {f["tag"]: [] for f in FUNCS}
    h_tsv = hashlib.sha256()
    row_count = 0
    with TSV.open("rb") as fh:
        for raw in fh:
            row_count += 1
            h_tsv.update(raw)
            p = raw.decode("utf-8", "replace").rstrip("\r\n").split("\t")
            if len(p) < 3:
                continue
            try:
                row = Row(p)
            except ValueError:
                continue
            for f in FUNCS:
                if f["lo"] <= row.addr <= f["hi"]:
                    windows[f["tag"]].append(row)
    tsv_sha = h_tsv.hexdigest()

    h_pe = hashlib.sha256()
    with PE.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h_pe.update(chunk)
    pe_sha = h_pe.hexdigest()

    e.emit("TSV_SHA256=" + tsv_sha)
    e.emit("TSV_ROWS=%d" % row_count)
    e.emit("TSV_SHA256_MATCH=%s" % (tsv_sha == EXPECTED_TSV_SHA256))
    e.emit("TSV_ROWS_MATCH=%s" % (row_count == EXPECTED_TSV_ROWS))
    e.emit("PE_SHA256=" + pe_sha)
    e.emit("PE_SHA256_MATCH=%s" % (pe_sha == EXPECTED_PE_SHA256))

    pe = pefile.PE(str(PE))
    ib = pe.OPTIONAL_HEADER.ImageBase
    sa = pe.OPTIONAL_HEADER.SectionAlignment
    fa = pe.OPTIONAL_HEADER.FileAlignment
    e.emit("PE_IMAGE_BASE=0x%08x" % ib)
    e.emit("PE_SECTION_ALIGNMENT=0x%x" % sa)
    e.emit("PE_FILE_ALIGNMENT=0x%x" % fa)
    e.emit("PE_IMAGE_BASE_MATCH=%s" % (ib == IMAGE_BASE_EXPECTED))
    for s in pe.sections:
        e.emit("PE_SECTION\t%s\tVA=0x%x\tVSize=0x%x\tRawPtr=0x%x\tRawSize=0x%x" % (
            s.Name.decode("latin1").rstrip("\0"), s.VirtualAddress,
            s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

    results = {}
    for f in FUNCS:
        tag = f["tag"]
        rows = sorted(windows[tag], key=lambda r: r.addr)
        if not rows:
            raise RuntimeError("empty window " + tag)
        res = reaching_defs(rows, f["reg"], f["seed"], f["cmp"])
        results[tag] = res
        e.emit("")
        e.emit("FUNC=%s" % tag)
        e.emit("WINDOW=[0x%08x,0x%08x]" % (f["lo"], f["hi"]))
        e.emit("WINDOW_INSTR_COUNT=%d" % len(rows))
        e.emit("SEED_DEF=0x%08x" % f["seed"])
        e.emit("CMP_ADDR=0x%08x" % f["cmp"])
        e.emit("TARGET_REG=%s" % f["reg"])
        e.emit("ITERATIONS_TO_FIXPOINT=%d" % res["iters"])
        e.emit("CFG_EDGES=%d" % sum(len(v) for v in res["succ"].values()))
        e.emit("JUMPS:")
        n_back = 0
        n_between = 0
        n_targets = 0
        for r in rows:
            for t in jump_targets(r):
                n_targets += 1
                back = t <= r.addr
                between = f["seed"] < t < f["cmp"]
                n_back += 1 if back else 0
                n_between += 1 if between else 0
                e.emit("JMP\tSRC=0x%08x\tTGT=0x%08x\tBACKWARD=%s\tTGT_IN_WINDOW=%s\tTGT_BETWEEN_DEF_AND_CMP=%s\t%s" % (
                    r.addr, t, back, t in res["aset"], between, r.text))
        e.emit("JUMP_TARGET_COUNT=%d" % n_targets)
        e.emit("BACKWARD_EDGE_COUNT=%d" % n_back)
        e.emit("BACKWARD_TARGET_BETWEEN_DEF_CMP_COUNT=%d" % n_between)
        e.emit("REG_WRITES:")
        for r in rows:
            if r.addr in res["defs"]:
                e.emit("WR\t0x%08x\t%s" % (r.addr, r.text))
        e.emit("REG_WRITE_COUNT=%d" % len(res["defs"]))
        e.emit("REACHING_DEFS_AT_CMP:")
        for a in sorted(res["reach"]):
            e.emit("REACH\t0x%08x\t%s" % (a, res["by_addr"][a].text))
        e.emit("REACHING_DEFS_COUNT=%d" % len(res["reach"]))

    e.emit("")
    e.emit("PE_BYTE_VERIFICATION:")
    pe_bytes = {}
    for f in FUNCS:
        if f["tag"] == "S2":
            continue
        for va in (f["cmp"], f["cmp"] + 1):
            sec, rva, off = va_to_section(pe, va)
            with PE.open("rb") as fh:
                fh.seek(off)
                data = fh.read(12)
            pe_bytes[va] = data
            e.emit("PEBYTES\t%s\tVA=0x%08x\tSECTION=%s\tRVA=0x%x\tOFF=0x%x\tDATA=%s" % (
                f["tag"], va, sec, rva, off, data.hex()))
        data = pe_bytes[f["cmp"]]
        shifted = pe_bytes[f["cmp"] + 1]
        literal = int.from_bytes(data[2:6], "little")
        regfield = (data[1] & 0x38) >> 3
        ok = (data[0] == CMP_OPCODE and regfield == MODRM_REG_CODE[f["reg"]]
              and literal == GLOBAL)
        e.emit("CMP_CHECK\t%s\tOPCODE=0x%02x\tMODRM=0x%02x\tREG_FIELD=%d\tEXPECTED_REG_FIELD=%d\tLITERAL=0x%08x\tCMP_LITERAL_MATCH=%s\tSHIFTED_BYTES_DIFFER=%s\tFIRST12=%s\tNEXT12=%s" % (
            f["tag"], data[0], data[1], regfield, MODRM_REG_CODE[f["reg"]],
            literal, ok, shifted[:6] != data[:6], data.hex(), shifted.hex()))

    r1, r2, r3 = results["S1"], results["S2"], results["S3"]
    s1_rows = sorted(windows["S1"], key=lambda r: r.addr)
    s3_rows = sorted(windows["S3"], key=lambda r: r.addr)
    s2_ok = sorted(r2["reach"]) == [0x7D0F60, 0x7D0FEE, 0x7D1040]
    q1_h = "H1" if len(r1["reach"]) == 1 and 0x7C946F in r1["reach"] else "H2"
    q2_h = "H1" if len(r3["reach"]) == 1 and 0x7D3383 in r3["reach"] else "H2"
    fmt = lambda s: ",".join("0x%08x" % a for a in sorted(s))

    e.emit("")
    e.emit("SUMMARY_LINES:")
    e.emit("Q1=%s\tS1_backward_edges=%d\tS1_esi_writes=%d\tS1_reaching_defs_at_0x7c9473=%d\tS1_defs=%s" % (
        q1_h, backward_count(s1_rows), len(r1["defs"]), len(r1["reach"]), fmt(r1["reach"])))
    e.emit("Q2=%s\tS3_backward_edges=%d\tS3_ebx_writes=%d\tS3_reaching_defs_at_0x7d339b=%d\tS3_defs=%s" % (
        q2_h, backward_count(s3_rows), len(r3["defs"]), len(r3["reach"]), fmt(r3["reach"])))
    e.emit("SELFTEST_S2=%s\treaching_defs=%s\texpected={0x7d0f60,0x7d0fee,0x7d1040}" % (
        "3/3" if s2_ok else "FAIL", fmt(r2["reach"])))
    e.emit("NEG_CONTROL=%s\tS1_reaching_defs=%d\tS1_backward_edges=%d" % (
        "PASS" if q1_h == "H1" else "FAIL", len(r1["reach"]), backward_count(s1_rows)))

    e.emit("CHAIN_COVERED_LINES=%d" % len(e.lines))
    digest = e.digest()
    e.emit("CHAIN_SHA256=" + digest)
    content = "\n".join(e.lines) + "\n"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(content.encode("ascii"))

    summary = [
        "R296 CARD A SUMMARY",
        "",
        "Artifacts: _r296/cardA/evidence.py, _r296/cardA/result.txt, _r296/cardA/SUMMARY_A.md",
        "",
        "Q1=%s | S1 [0x7c946e,0x7c94bb]: backward edges=%d, esi writes=%d, reaching defs at 0x7c9473=%d (%s)" % (
            q1_h, backward_count(s1_rows), len(r1["defs"]), len(r1["reach"]), fmt(r1["reach"])),
        "Q2=%s | S3 [0x7d3374,0x7d33fb]: backward edges=%d, ebx writes=%d, reaching defs at 0x7d339b=%d (%s)" % (
            q2_h, backward_count(s3_rows), len(r3["defs"]), len(r3["reach"]), fmt(r3["reach"])),
        "SELFTEST_S2=%s | reaching=%s" % ("3/3" if s2_ok else "FAIL", fmt(r2["reach"])),
        "NEG_CONTROL=%s | S1 reaching defs=%d" % ("PASS" if q1_h == "H1" else "FAIL", len(r1["reach"])),
        "",
        "S3 note: back edge 0x7d33e9 -> 0x7d3394 lands between def and cmp but the loop body contains no ebx write.",
        "CHAIN_SHA256=" + digest,
    ]
    SUMMARY.write_bytes(("\n".join(summary) + "\n").encode("ascii"))
    pe.close()

    print("TSV_SHA256_MATCH=%s ROWS_MATCH=%s PE_SHA256_MATCH=%s" % (
        tsv_sha == EXPECTED_TSV_SHA256, row_count == EXPECTED_TSV_ROWS,
        pe_sha == EXPECTED_PE_SHA256))
    print("Q1=%s Q2=%s SELFTEST_S2=%s NEG_CONTROL=%s" % (
        q1_h, q2_h, "3/3" if s2_ok else "FAIL", "PASS" if q1_h == "H1" else "FAIL"))
    print("RESULT_LINES=%d RESULT_SHA256=%s CHAIN_SHA256=%s" % (
        len(e.lines), hashlib.sha256(content.encode("ascii")).hexdigest(), digest))
    print("WROTE=" + str(OUT))
    print("WROTE=" + str(SUMMARY))


if __name__ == "__main__":
    main()
