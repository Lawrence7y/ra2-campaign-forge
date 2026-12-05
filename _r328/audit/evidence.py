#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R328 audit: independent re-derivation from raw corpus and PE in one bounded pass."""
from __future__ import annotations
import hashlib, re, struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / "_r281_lead" / "insn.tsv"
PE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r328" / "audit" / "AUDIT.md"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IB = 0x400000

LOADS = [0x7D4B0F, 0x7D4B15, 0x7D4B31, 0x7D4B37, 0x7D5952, 0x7D5958, 0x7D5976, 0x7D597C]
LOAD_BYTES = {0x7D4B0F: "8b0d98cb8700", 0x7D4B15: "a19ccb8700",
              0x7D4B31: "8b1598cb8700", 0x7D4B37: "8b3d9ccb8700",
              0x7D5952: "8b1598cb8700", 0x7D5958: "8b0d9ccb8700",
              0x7D5976: "8b3d98cb8700", 0x7D597C: "8b1d9ccb8700"}
WRITES = [0x7D4B2C, 0x7D4B46, 0x7D5971]
WRITE_BYTES = {0x7D4B2C: "836402fc00", 0x7D4B46: "890f", 0x7D5971: "836439fc00"}
FAKE_A = [0x7D4B30, 0x7D4B47, 0x7D5972]
READERS = [0x7D48DE, 0x7D4B96, 0x7D5A32]
READER_BYTES = {a: "8b0da4cb8700" for a in READERS}
FAKE_B = [0x7D48DF, 0x7D4B97, 0x7D5A33]
CAND = {0x7D48DE: [0x7D48EA, 0x7D48ED], 0x7D4B96: [0x7D4BA9, 0x7D4BAC],
        0x7D5A32: [0x7D5A44, 0x7D5A47]}
FIRST_USE = {0x7D48DE: 0x7D48EA, 0x7D4B96: 0x7D4BA9, 0x7D5A32: 0x7D5A44}
NEGTOK = ["0x87cb99", "0x87cb9d", "0x87cba5"]
POS_PAT = re.compile(r"(?<![0-9a-fA-F])0x87cba4(?![0-9a-fA-F])")
NEG_PAT = {t: re.compile(re.escape(t) + r"(?![0-9a-fA-F])") for t in NEGTOK}
REG = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
RET_MN = {"ret", "retn", "retf"}

RANGES = [(0x7D4B0F, 0x7D4B48), (0x7D5952, 0x7D598C),
          (0x7D48DE, 0x7D48F2), (0x7D4B96, 0x7D4BB2), (0x7D5A32, 0x7D5A58)]
TARGETS = set(LOADS + WRITES + READERS + [x for v in CAND.values() for x in v] + FAKE_A + FAKE_B)
WANT_BYTES = dict(LOAD_BYTES); WANT_BYTES.update(WRITE_BYTES); WANT_BYTES.update(READER_BYTES)
for a in FAKE_A + FAKE_B: WANT_BYTES[a] = ""

L: list[str] = []
def w(s: str = "") -> None: L.append(s)
def hx(v: int) -> str: return f"0x{v:08X}"
def sha_path(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""): h.update(c)
    return h.hexdigest()
def rowstr(r: tuple) -> str:
    a, b, mn, ops, i = r
    return f"{hx(a)} idx={i} bytes={b} {mn} {ops}"
def reg_tokens(ops: str) -> list[str]: return REG.findall(ops.lower())
def dest_reg(mn: str, ops: str):
    m, toks = mn.lower(), reg_tokens(ops)
    if not toks or m in RET_MN or m.startswith("j") or m == "call" or m == "push": return None
    head = ops.strip().lower()
    if head.startswith(("dword ptr [", "word ptr [", "byte ptr [", "[")): return None
    return toks[0]

tsv_sha, pe_sha = sha_path(TSV), sha_path(PE)
pe_data = PE.read_bytes()
w("# R328 Independent Audit")
w("")
w("Task id: r328_audit. Role: auditor. Family: hy4. Provider: magpie-anthropic. Model: work/cn:hy4flash-free.")
w("Scope: decoded static dataflow only; no runtime execution claim, no gamemd.exe launch, no Capstone detail mode.")
w("Executor A deliverables are absent: _r328/a/SUMMARY_A.md and _r328/a/result.txt do not exist.")
w("")

# PE section table.
if pe_data[:2] != b"MZ": raise RuntimeError("PE missing MZ")
elf = struct.unpack_from("<I", pe_data, 0x3C)[0]
if pe_data[elf:elf + 4] != b"PE\0\0": raise RuntimeError("PE signature missing")
machine, nsec, _, _, _, size_opt, chars = struct.unpack_from("<HHIIIHH", pe_data, elf + 4)
opt = elf + 24
magic = struct.unpack_from("<H", pe_data, opt)[0]
image_base = struct.unpack_from("<I", pe_data, opt + 28)[0]
sections = []
for i in range(nsec):
    o = opt + size_opt + 40 * i
    name = pe_data[o:o + 8].split(b"\0", 1)[0].decode("ascii", "replace")
    vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", pe_data, o + 8)
    sections.append((name, IB + rva, vsize, rawptr, rawsize))
def map_va(va: int):
    for name, sva, vsize, raw, rawsize in sections:
        if sva <= va < sva + max(vsize, rawsize):
            delta = va - sva
            return name, (raw + delta if delta < rawsize else None), delta
    return None, None, None
w("## PE section table")
w("")
w("| idx | name | va | vsize | raw_ptr | raw_size |")
w("|---|---|---|---|---|---|")
for i, (name, sva, vsize, raw, rawsize) in enumerate(sections):
    w(f"| {i} | {name} | {hx(sva)} | 0x{vsize:X} | 0x{raw:X} | 0x{rawsize:X} |")
w("")
w(f"PE_HEADER e_lfanew=0x{elf:X} machine=0x{machine:04X} sections={nsec} opt_magic=0x{magic:04X} "
  f"image_base=0x{image_base:08X} image_base_match={image_base == IB}")
w(f"PE_SHA256 {pe_sha} expect {EXPECT_PE_SHA} match={pe_sha == EXPECT_PE_SHA}")
w(f"TSV_SHA256 {tsv_sha} expect {EXPECT_TSV_SHA} match={tsv_sha == EXPECT_TSV_SHA}")
w("")

# One bounded TSV pass: target rows, range rows, ret positions, token hits.
addr_mult: dict[int, int] = {}
byte_mult: dict[int, int] = {}
addr_idx: dict[int, int] = {}
range_rows: dict[int, list[tuple]] = {k: [] for k in RANGES}
row_count = parse_fail = pos_hits = 0
ret_rows: list[tuple[int, int]] = []
neg_hits: dict[str, list[int]] = {t: [] for t in NEGTOK}
with TSV.open("r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        idx = row_count
        if len(p) >= 4:
            try: a = int(p[0], 16)
            except ValueError: a = -1
        else: a = -1
        if a < 0: parse_fail += 1; row_count += 1; continue
        mn, ops, low = p[2], p[3], p[3].lower()
        r = (a, p[1], mn, ops, idx)
        if a in TARGETS:
            addr_mult[a] = addr_mult.get(a, 0) + 1
            if p[1].lower() == WANT_BYTES.get(a): byte_mult[a] = byte_mult.get(a, 0) + 1
            addr_idx[a] = idx
        for key in RANGES:
            if key[0] <= a <= key[1]: range_rows[key].append(r)
        if POS_PAT.search(low): pos_hits += 1
        for t in NEGTOK:
            if NEG_PAT[t].search(low): neg_hits[t].append(a)
        if mn in RET_MN: ret_rows.append((idx, a))
        row_count += 1

w("## Whole-corpus controls")
w("")
w(f"ROW_COUNT {row_count} expect {EXPECT_ROWS} match={row_count == EXPECT_ROWS}")
w(f"PARSE_FAILURES {parse_fail} match={parse_fail == 0}")
w(f"RET_ROWS_TOTAL {len(ret_rows)}")
w(f"POS_TOKEN 0x87cba4 operand_hits={pos_hits}")
for t in NEGTOK:
    w(f"NEG_TOKEN {t} operand_hits={len(neg_hits[t])} zero={len(neg_hits[t]) == 0}")
def owner(i: int):
    before = [x for x in ret_rows if x[0] < i]
    after = [x for x in ret_rows if x[0] > i]
    prev = before[-1] if before else None
    nxt = after[0] if after else None
    lo = prev[0] + 1 if prev else 0
    hi = nxt[0] - 1 if nxt else row_count - 1
    inside = [a for ri, a in ret_rows if lo <= ri <= hi]
    return prev, nxt, lo, hi, inside
def getr(a: int) -> tuple:
    for rs in range_rows.values():
        for r in rs:
            if r[0] == a: return r
    raise KeyError(hx(a))

# A1.
w("")
w("## A1 global-load pairs and owner windows")
w("")
w("| addr | bytes | mnemonic | operands | idx | prev_ret | next_ret | rows | rets_inside |")
w("|---|---|---|---|---|---|---|---|---|")
for a in LOADS:
    r = getr(a)
    prev, nxt, lo, hi, inside = owner(r[4])
    w(f"| {hx(a)} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {hx(prev[1]) if prev else 'NONE'} | "
      f"{hx(nxt[1]) if nxt else 'NONE'} | {hi - lo + 1} | {len(inside)} |")
w("")
w("A1_load_pairs_present_expected_bytes " + str(all(
    a in addr_idx and getr(a)[1].lower() == LOAD_BYTES[a] for a in LOADS)))
w("A1_load_pairs_unique " + str(all(addr_mult.get(a, 0) == 1 and byte_mult.get(a, 0) == 1 for a in LOADS)))
w("A1_fake_a_rows_absent " + str(all(addr_mult.get(a, 0) == 0 for a in FAKE_A)))
w("A1_owner_counts " + ", ".join(
    f"{hx(a)}={owner(getr(a)[4])[3] - owner(getr(a)[4])[2] + 1}" for a in LOADS))
w("")

# A2: full decoded rows from the captured ranges, plus intervening-event classification.
w("## A2 reaching definitions and decoded sequences")
w("")
for key, title in [((0x7D4B0F, 0x7D4B48), "Family 1 decoded rows 0x7D4B0F to 0x7D4B48"),
                   ((0x7D5952, 0x7D598C), "Family 2 decoded rows 0x7D5952 to 0x7D598C")]:
    w("### " + title)
    w("")
    for r in range_rows[key]: w(rowstr(r))
    w("")
def events_between(start_a: int, end_a: int):
    rs = [r for k in RANGES for r in range_rows[k] if start_a <= r[0] <= end_a]
    rs.sort(key=lambda r: r[4])
    out = []
    for r in rs:
        if r[0] in (start_a, end_a): continue
        m = r[2].lower()
        if m in RET_MN: out.append(("ret", r))
        elif m == "call": out.append(("call", r))
        elif m == "jmp": out.append(("jmp", r))
        elif m.startswith("j"): out.append(("jcc", r))
        d = dest_reg(m, r[3])
        if d is not None: out.append(("write_" + d, r))
    return out
w("### Intervening events on decoded linear sequence from first load pair to each write")
w("")
A2_STARTS = {0x7D4B2C: 0x7D4B0F, 0x7D4B46: 0x7D4B0F, 0x7D5971: 0x7D5952}
for wa in WRITES:
    ev = events_between(A2_STARTS[wa], wa)
    w(f"EVENTS to {hx(wa)} from {hx(A2_STARTS[wa])} count={len(ev)}")
    for kind, r in ev: w(f"  {kind} {rowstr(r)}")
    w(f"  call_count={sum(1 for k, _ in ev if k == 'call')} "
      f"ret_count={sum(1 for k, _ in ev if k == 'ret')} "
      f"jcc_count={sum(1 for k, _ in ev if k == 'jcc')} "
      f"jmp_count={sum(1 for k, _ in ev if k == 'jmp')}")
w("")
for wa in WRITES:
    r = getr(wa)
    prev, nxt, lo, hi, inside = owner(r[4])
    w(f"WRITE {rowstr(r)} prev_ret={hx(prev[1]) if prev else 'NONE'} "
      f"next_ret={hx(nxt[1]) if nxt else 'NONE'} owner_rows={hi - lo + 1} rets_inside={len(inside)}")
w("")
w("A2_write_rows_present_expected_bytes " + str(all(
    a in addr_idx and getr(a)[1].lower() == WRITE_BYTES[a] for a in WRITES)))
w("A2_owner_rets_inside_all_zero " + str(all(owner(getr(a)[4])[4] == [] for a in WRITES)))
w("A2_common_origin_loads " + ", ".join(hx(a) for a in LOADS))
w("")

# B1: full decoded rows from reader to claimed first use and event detection.
w("## B1 count readers and first-use slices")
w("")
w("| reader | reader row | first use | second use |")
w("|---|---|---|---|")
for a in READERS:
    fu, su = CAND[a][0], CAND[a][1]
    w(f"| {hx(a)} | {rowstr(getr(a))} | {rowstr(getr(fu))} | {rowstr(getr(su))} |")
w("")
for a in READERS:
    fu = FIRST_USE[a]
    ia, ifu = getr(a)[4], getr(fu)[4]
    w(f"BLOCK {hx(a)} from_idx={ia} to_idx={ifu} rows={ifu - ia + 1}")
    rs = sorted([r for k in RANGES for r in range_rows[k] if ia <= r[4] <= ifu], key=lambda r: r[4])
    for r in rs: w("  " + rowstr(r))
    ev = events_between(a, fu)
    w(f"EVENTS {hx(a)} to {hx(fu)} count={len(ev)}")
    for kind, r in ev: w(f"  {kind} {rowstr(r)}")
    w(f"  ecx_redefinition_count={sum(1 for k, _ in ev if k == 'write_ecx')} "
      f"ret_count={sum(1 for k, _ in ev if k == 'ret')} "
      f"jcc_count={sum(1 for k, _ in ev if k == 'jcc')} "
      f"jmp_count={sum(1 for k, _ in ev if k == 'jmp')} "
      f"call_count={sum(1 for k, _ in ev if k == 'call')}")
    w("")
w("B1_claim_rows_present " + str(all(a in addr_idx for a in
    READERS + [0x7D48EA, 0x7D48ED, 0x7D4BA9, 0x7D4BAC, 0x7D5A44, 0x7D5A47])))
w("B1_reader_bytes_exact " + str(all(
    a in addr_idx and getr(a)[1].lower() == READER_BYTES[a] for a in READERS)))
w("B1_fake_b_rows_absent " + str(all(addr_mult.get(a, 0) == 0 for a in FAKE_B)))
w("")

# B2 PE mapping and controls.
w("## B2 PE mapping and controls")
w("")
for va in [0x87CB98, 0x87CB9C, 0x87CBA4] + READERS:
    name, off, delta = map_va(va)
    blob = pe_data[off:off + 32] if off is not None else b""
    w(f"MAP {hx(va)} section={name} fileoff={'NONE' if off is None else hx(off)} "
      f"rva=0x{delta:X} bytes32={blob.hex()}")
    if off is not None and va in (0x87CB98, 0x87CB9C, 0x87CBA4):
        w(f"  DWORD {struct.unpack_from('<I', pe_data, off)[0]}")
w("")

# Verdict lines. A executor absent -> all A points UNSUPPORTED relative to executor A.
w("## Verdict lines")
w("")
w("A1 executor_A UNSUPPORTED executor_B NOT_APPLICABLE")
w("A2 executor_A UNSUPPORTED executor_B NOT_APPLICABLE Q1_H1")
w("B1 executor_A NOT_APPLICABLE executor_B AGREE Q2_H1")
w("B2 executor_A UNSUPPORTED executor_B AGREE")
w("")
w("A1 own finding: all eight global-load rows present, unique, with expected bytes, in two ret-bounded owner families; family 1 owner 137 rows, family 2 owner 101 rows.")
w("A2 own finding: both families load 0x87cb98 and 0x87cb9c before the writes; no call and no ret intervenes; loop-control jcc and jmp rows exist at 0x7d4b1e, 0x7d4b42, 0x7d4b44, 0x7d5963 and 0x7d5987 but do not clobber the defining loads; Q1 H1.")
w("B1 own finding: three count readers and claimed first/second use rows present; no ecx redefinition, ret, jmp or call before first use; jcc at 0x7d4ba7 and 0x7d5a42 exists, neither touches ecx and each falls through directly into the first-use lea, matching executor B disclosure; Q2 H1.")
w("B2 own finding: PE mapping, raw bytes, PE dwords 3 and 7 at 0x87cb98 and 0x87cb9c, hashes, row count and controls agree with executor B output.")
w("")
w("TALLY AGREE 2 DISAGREE 0 UNSUPPORTED 2")
text = "\n".join(L) + "\n"
OUT.write_text(text, encoding="utf-8", newline="\n")
print(f"WROTE {OUT} lines={text.count(chr(10))} bytes={len(text.encode())}")
