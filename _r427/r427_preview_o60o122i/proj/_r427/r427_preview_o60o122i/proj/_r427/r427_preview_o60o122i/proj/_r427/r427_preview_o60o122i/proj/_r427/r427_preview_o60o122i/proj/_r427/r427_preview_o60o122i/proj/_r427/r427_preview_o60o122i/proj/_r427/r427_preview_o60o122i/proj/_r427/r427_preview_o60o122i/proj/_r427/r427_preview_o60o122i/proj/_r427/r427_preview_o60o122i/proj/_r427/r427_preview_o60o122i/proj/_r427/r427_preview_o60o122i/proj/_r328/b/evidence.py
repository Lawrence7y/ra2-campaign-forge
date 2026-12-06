#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R328 Card B: decoded first-use dataflow for three count reads."""
from __future__ import annotations
import hashlib, re, struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / "_r281_lead" / "insn.tsv"
PE = ROOT / "ra2bench" / "gamemd.exe"
OUT = ROOT / "_r328" / "b"
OUT.mkdir(parents=True, exist_ok=True)
RESULT = OUT / "result.txt"

EXPECT_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
IB = 0x400000
COUNT = 0x87CBA4
READERS = [0x7D48DE, 0x7D4B96, 0x7D5A32]
FAKES = [0x7D48DF, 0x7D4B97, 0x7D5A33]
NEGTOK = ["0x87cb99", "0x87cb9d", "0x87cba5"]
CAND = {0x7D48DE: [0x7D48EA, 0x7D48ED], 0x7D4B96: [0x7D4BA9], 0x7D5A32: [0x7D5A44]}
EXPECT_BYTES = {a: "8b0da4cb8700" for a in READERS}
POS_PAT = re.compile(r"(?<![0-9a-fA-F])0x87cba4(?![0-9a-fA-F])")
NEG_PAT = {t: re.compile(re.escape(t) + r"(?![0-9a-fA-F])") for t in NEGTOK}

L: list[str] = []
def w(s: str = "") -> None: L.append(s)
def hx(v: int) -> str: return f"0x{v:08X}"
def sha_bytes(b: bytes) -> str: return hashlib.sha256(b).hexdigest()
def sha_path(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""): h.update(c)
    return h.hexdigest()

tsv_sha, pe_sha = sha_path(TSV), sha_path(PE)
pe_data = PE.read_bytes()
w("SECTION 1 CORPUS_HASH_AND_PE")
w(f"TSV_PATH {TSV}")
w(f"TSV_SHA256 {tsv_sha} EXPECT {EXPECT_TSV_SHA} MATCH {tsv_sha == EXPECT_TSV_SHA}")
w(f"PE_PATH {PE}")
w(f"PE_SHA256 {pe_sha} EXPECT {EXPECT_PE_SHA} MATCH {pe_sha == EXPECT_PE_SHA}")
if pe_data[:2] != b"MZ": raise RuntimeError("PE missing MZ")
e_lfanew = struct.unpack_from("<I", pe_data, 0x3C)[0]
if pe_data[e_lfanew:e_lfanew + 4] != b"PE\0\0": raise RuntimeError("PE signature missing")
machine, nsec, _, _, _, size_opt, chars = struct.unpack_from("<HHIIIHH", pe_data, e_lfanew + 4)
opt_off = e_lfanew + 24
magic = struct.unpack_from("<H", pe_data, opt_off)[0]
entry = struct.unpack_from("<I", pe_data, opt_off + 16)[0]
image_base = struct.unpack_from("<I", pe_data, opt_off + 28)[0]
file_align = struct.unpack_from("<I", pe_data, opt_off + 36)[0]
sect_align = struct.unpack_from("<I", pe_data, opt_off + 32)[0]
size_image = struct.unpack_from("<I", pe_data, opt_off + 56)[0]
w(f"PE_HEADER e_lfanew=0x{e_lfanew:X} machine=0x{machine:04X} sections={nsec} "
  f"opt_magic=0x{magic:04X} image_base=0x{image_base:08X} entry=0x{entry:08X} "
  f"size_image=0x{size_image:X} file_align=0x{file_align:X} sect_align=0x{sect_align:X} chars=0x{chars:04X}")
w("SECTION_TABLE name va vsize raw_ptr raw_size characteristics")
sections = []
for i in range(nsec):
    o = opt_off + size_opt + 40 * i
    name = pe_data[o:o + 8].split(b"\0", 1)[0].decode("ascii", "replace")
    vsize, rva, rawsize, rawptr = struct.unpack_from("<IIII", pe_data, o + 8)
    sc = struct.unpack_from("<I", pe_data, o + 36)[0]
    sections.append((name, IB + rva, vsize, rawptr, rawsize, sc))
    w(f"SEC {i} {name:<8} va=0x{IB + rva:08X} vsize=0x{vsize:X} raw=0x{rawptr:X} "
      f"rawsize=0x{rawsize:X} chars=0x{sc:08X}")
w(f"IMAGE_BASE_MATCH {image_base == IB}")
def map_va(va: int):
    for name, sva, vsize, raw, rawsize, _ in sections:
        if sva <= va < sva + max(vsize, rawsize):
            delta = va - sva
            return name, (raw + delta if delta < rawsize else None), delta
    return None, None, None

rows, addr_idx, parse_fail, row_count = [], {}, 0, 0
addr_mult, byte_mult = {}, {}
negt_hits = {t: [] for t in NEGTOK}
pos_token_hits = 0
ret_pairs = []
with TSV.open("r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        p = line.rstrip("\n").split("\t")
        if len(p) < 4: parse_fail += 1; continue
        try: a = int(p[0], 16)
        except ValueError: parse_fail += 1; continue
        row_count += 1
        mn, ops, low = p[2], p[3], p[3].lower()
        if a in READERS: addr_mult[a] = addr_mult.get(a, 0) + 1
        if p[1].lower() == EXPECT_BYTES.get(a, "\0"): byte_mult[a] = byte_mult.get(a, 0) + 1
        if POS_PAT.search(low): pos_token_hits += 1
        for t in NEGTOK:
            if NEG_PAT[t].search(low): negt_hits[t].append(a)
        if mn in ("ret", "retn", "retf"): ret_pairs.append((len(rows), a, p[1], mn, ops))
        rows.append((a, p[1], mn, ops, len(rows)))
        addr_idx[a] = len(rows) - 1
w(""); w("SECTION 2 WHOLE_CORPUS_GUARDS")
w(f"ROW_COUNT {row_count} EXPECT {EXPECT_ROWS} MATCH {row_count == EXPECT_ROWS}")
w(f"PARSE_FAILURES {parse_fail} MATCH {parse_fail == 0}")
for a in READERS:
    w(f"POS_ROW {hx(a)} count={addr_mult.get(a, 0)} exact_bytes={byte_mult.get(a, 0)} "
      f"expect_bytes={EXPECT_BYTES[a]} unique={addr_mult.get(a, 0) == 1 and byte_mult.get(a, 0) == 1}")
for a in FAKES:
    w(f"FAKE_ROW {hx(a)} count={addr_mult.get(a, 0)} ABSENT {addr_mult.get(a, 0) == 0}")
w(f"POS_TOKEN 0x87cba4 operand_hits={pos_token_hits}")
for t in NEGTOK:
    w(f"NEG_TOKEN {t} operand_hits={len(negt_hits[t])} ZERO {len(negt_hits[t]) == 0} "
      f"sample={[hx(x) for x in negt_hits[t][:8]]}")
w(f"RET_ROWS_TOTAL {len(ret_pairs)}")
def emit_row(r, tag=""):
    return f"{tag}{r[0]:08X} idx={r[4]:<8} bytes={r[1]:<20} {r[2]:<8} {r[3]}"
per_reader = {}
for A in READERS:
    i = addr_idx.get(A)
    if i is None: w(f"MISSING_READER {hx(A)}"); continue
    before = after = None
    for ri, ra, rb, rm, ro in ret_pairs:
        if ri < i: before = (ri, ra, rb, rm, ro)
        elif ri > i and after is None: after = (ri, ra, rb, rm, ro); break
    lo = before[0] + 1 if before else 0
    hi = after[0] - 1 if after else len(rows) - 1
    rets_inside = [(ri, ra) for ri, ra, *_ in ret_pairs if lo <= ri <= hi]
    cand_rows = []
    for c in CAND[A]:
        j = addr_idx.get(c); cand_rows.append((c, j, rows[j] if j is not None else None))
    per_reader[A] = {"i": i, "before": before, "after": after, "lo": lo, "hi": hi,
                     "rets_inside": rets_inside, "cand": cand_rows}
w(""); w("SECTION 3 READER_ROWS_AND_CANDIDATES")
for A in READERS:
    d = per_reader.get(A)
    if not d: continue
    w(f"READER {hx(A)} " + emit_row(rows[d["i"]]))
    for c, j, rr in d["cand"]:
        w(f"CANDIDATE {hx(c)} " + (emit_row(rr) if rr else "MISSING"))
    w(f"WINDOW {hx(A)} lo_idx={d['lo']} hi_idx={d['hi']} row_count={d['hi'] - d['lo'] + 1} "
      f"prev_ret={hx(d['before'][1]) if d['before'] else 'NONE'} "
      f"next_ret={hx(d['after'][1]) if d['after'] else 'NONE'} "
      f"rets_inside={[hx(x[1]) for x in d['rets_inside']]}")
w(""); w("SECTION 4 READER_TO_CANDIDATE_ROWS")
for A in READERS:
    d = per_reader.get(A)
    if not d: continue
    ends = [j for _, j, rr in d["cand"] if j is not None]
    end = max(ends) if ends else d["i"]
    w(f"BLOCK {hx(A)} from_idx={d['i']} to_idx={end} rows={end - d['i'] + 1}")
    for k in range(d["i"], end + 1): w("  " + emit_row(rows[k]))

def reg_tokens(ops: str) -> list[str]:
    return re.findall(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", ops.lower())
def writes_first_reg(mn: str, ops: str):
    toks = reg_tokens(ops)
    if not toks: return False, False
    first, m, head = toks[0], mn.lower(), ops.strip().lower()
    if head.startswith(("dword ptr [", "word ptr [", "byte ptr [", "[")): return False, True
    wm = {"mov","lea","add","sub","xor","or","and","inc","dec","neg","not","imul","mul","idiv","div",
          "shl","shr","sar","rol","ror","pop","movzx","movsx","xchg","adc","sbb","bsf","bsr","bswap"}
    if m in wm:
        rest = ops.lower().split(",", 1)[1] if "," in ops else ""
        return True, (first in rest)
    return False, True
def reads_ecx_source(mn: str, ops: str) -> bool:
    m, parts = mn.lower(), [x.strip().lower() for x in ops.split(",")]
    if m in {"mov","lea","add","sub","xor","or","and","imul","adc","sbb","shl","shr","sar","movzx",
             "movsx","pop","xchg","cmovz","cmovnz","cmove","cmovne","bsf","bsr"}:
        src = parts[1:] if len(parts) > 1 else []
    else: src = parts
    return any(re.search(r"\becx\b", x) for x in src)
def classify(mn: str, ops: str) -> str:
    m, head = mn.lower(), ops.strip().lower()
    if m.startswith("lea"): return "address"
    if m in ("cmp", "test"): return "compare"
    if m in ("add","sub","imul","mul","xor","and","or","shl","shr","sar","inc","dec","neg","not"): return "arithmetic"
    if m == "push": return "push"
    if m == "call": return "call"
    if m in ("mov","movzx","movsx") and head.startswith(("dword ptr [","word ptr [","byte ptr [","[")): return "store"
    return "other"
w(""); w("SECTION 5 FORWARD_DATAFLOW_SLICE_ECX")
for A in READERS:
    d = per_reader.get(A)
    if not d: continue
    i, limit, first = d["i"], min(d["hi"], d["i"] + 40), None
    w(f"SLICE {hx(A)} reader_idx={i} owner_hi_idx={d['hi']} scan_to_idx={limit}")
    for k in range(i, limit + 1):
        r = rows[k]; mn, ops = r[2], r[3]
        wr, rd = writes_first_reg(mn, ops)
        src = reads_ecx_source(mn, ops)
        ctl = mn.lower() in ("call","ret","retn","retf") or mn.lower().startswith("j")
        w(f"  S idx={k} {emit_row(r)} writes_first={int(wr)} reads_first={int(rd)} "
          f"reads_ecx_source={int(src)} control={int(ctl)} ecx_tokens={reg_tokens(ops)}")
        if k == i: continue
        if first is None and src:
            first = (k, r, classify(mn, ops)); break
        if mn.lower() in ("ret","retn","retf"): break
    if first:
        k, r, cl = first
        w(f"FIRST_USE {hx(A)} idx={k} {emit_row(r)} class={cl} "
          f"same_owner={d['lo'] <= k <= d['hi']} before_ret={k < d['hi'] or d['after'] is None} "
          f"candidate_match={any(r[0] == c for c, _, _ in d['cand'])}")
    else: w(f"FIRST_USE {hx(A)} UNRESOLVED in scan window")
w(""); w("SECTION 6 SUBSEQUENT_8_ROW_CHAIN")
for A in READERS:
    d = per_reader.get(A)
    if not d: continue
    starts = [j for _, j, rr in d["cand"] if j is not None]
    end = max(starts) if starts else d["i"]
    w(f"CHAIN {hx(A)} start_idx={end} next_eight_rows")
    for k in range(end + 1, min(end + 8, len(rows) - 1) + 1):
        r = rows[k]; w(f"  C idx={k} {emit_row(r)} regs={reg_tokens(r[3])}")
w(""); w("SECTION 7 PE_ANCHORS")
for A in READERS:
    name, off, delta = map_va(A)
    blob = pe_data[off:off + 32] if off is not None else b""
    w(f"ANCHOR {hx(A)} section={name} fileoff=0x{off:X} rva=0x{delta:X} len={len(blob)} sha256={sha_bytes(blob)}")
    w(f"ANCHOR_BYTES {hx(A)} {blob.hex()}")
    w(f"ANCHOR_PREFIX_MATCH {hx(A)} {blob[:6].hex() == EXPECT_BYTES[A]}")
name, off, delta = map_va(COUNT)
if off is not None:
    cnt = struct.unpack_from("<I", pe_data, off)[0]
    w(f"COUNT_VA {hx(COUNT)} section={name} fileoff=0x{off:X} rva=0x{delta:X} dword={cnt} (0x{cnt:X})")
    w(f"COUNT_RAW32 {pe_data[off:off + 32].hex()}")
else: w(f"COUNT_VA {hx(COUNT)} UNMAPPED")
w(""); w("SECTION 8 CONTROLS_AND_VERDICT_INPUTS")
w(f"CTRL_TSV_HASH_MATCH {tsv_sha == EXPECT_TSV_SHA}")
w(f"CTRL_PE_HASH_MATCH {pe_sha == EXPECT_PE_SHA}")
w(f"CTRL_ROW_COUNT_MATCH {row_count == EXPECT_ROWS}")
w(f"CTRL_PARSE_FAILURES_ZERO {parse_fail == 0}")
w(f"CTRL_POS_ROWS_UNIQUE_ALL {all(addr_mult.get(a, 0) == 1 and byte_mult.get(a, 0) == 1 for a in READERS)}")
w(f"CTRL_FAKE_ROWS_ABSENT_ALL {all(addr_mult.get(a, 0) == 0 for a in FAKES)}")
w(f"CTRL_NEG_TOKENS_ZERO_ALL {all(len(negt_hits[t]) == 0 for t in NEGTOK)}")
w("VERDICT_NOTE decoded static dataflow only; no runtime execution claim")
text = "\n".join(L) + "\n"
RESULT.write_text(text, encoding="utf-8", newline="\n")
print(f"WROTE {RESULT} lines={text.count(chr(10))} bytes={len(text.encode())}")
