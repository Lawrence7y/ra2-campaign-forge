#!/usr/bin/env python3
# Lead rule-D independent recomputation for R327W. One pass, bounded windows.
import hashlib, re, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM, X86_REG_EBX

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
R326V = ROOT / "_r326v/cardB/result.txt"
A_RES = ROOT / "_r327w/cardA/result.txt"
B_SUM = ROOT / "_r327w/cardB/SUMMARY_B.md"
OUT = ROOT / "_r327w/lead_verify.out"
H_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
H_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
IB = 0x400000
VT = {0x7e1afc, 0x7e1b04, 0x7e4e78, 0x7ea5f4, 0x7ee184, 0x7ee258, 0x7ee370, 0x7ee390}
out = []
def emit(s=""): out.append(str(s))
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()
def norm(s): return re.sub(r"\s+", " ", s.strip().lower())
def memkey(op):
    if op.type != X86_OP_MEM: return None
    b = op.mem.base; i = op.mem.index; d = op.mem.disp
    def rn(x): return "" if x == 0 else x
    if i != 0:
        return f"mem:{rn(b)}:{op.mem.scale}:{rn(i)}:{d}"
    return f"mem:{rn(b)}::0:{d}"
def parse_ts(line):
    # addr<TAB>bytes<TAB>mnemonic<TAB>operands
    parts = line.rstrip("\n").split("\t")
    if len(parts) != 4: return None
    try: va = int(parts[0], 16)
    except ValueError: return None
    return va, parts[1], parts[2], parts[3]

# hashes + authoritative match extraction
emit("=== CORPUS CONTROLS ===")
ht, hp = sha(TSV), sha(PE)
emit(f"TSV sha {ht} {'PASS' if ht==H_TSV else 'FAIL'}")
emit(f"PE  sha {hp} {'PASS' if hp==H_PE else 'FAIL'}")
assert ht == H_TSV and hp == H_PE
pat = re.compile(r"store=(0x[0-9a-f]+).*?dest='([^']+)'.*?body=\((\d+),(\d+),\d+\).*?load=(0x[0-9a-f]+).*?base='([a-z]+)'.*?indirect=(0x[0-9a-f]+)")
matches = []
for line in R326V.read_text().splitlines():
    m = pat.search(line)
    if m:
        matches.append(dict(store=int(m.group(1),16), dest=norm(m.group(2)),
                            body=(int(m.group(3)), int(m.group(4))),
                            load=int(m.group(5),16), base=m.group(6), indirect=int(m.group(7),16)))
    if line.startswith("exact_match_count"):
        claimed = int(line.split()[-1])
emit(f"R326V exact matches parsed {len(matches)} claimed {claimed} {'PASS' if len(matches)==claimed==16 else 'FAIL'}")
assert len(matches) == claimed == 16
strict = [m for m in matches if m["store"] < m["load"]]
loose = [m for m in matches if m["load"] < m["store"]]
emit(f"strict store<load {len(strict)} loose load<store {len(loose)} {'PASS' if len(strict)==9 and len(loose)==7 else 'FAIL'}")
assert len(strict) == 9 and len(loose) == 7

# find all target addresses
need = set()
for m in matches: need.update((m["store"], m["load"], m["indirect"]))
window_lo = min(m["store"] for m in matches) - 0x2000
window_hi = max(m["indirect"] for m in matches) + 0x2000
rows = []  # (rownum, va, bytes, mn, ops)
rownum = 0
with open(TSV, "r", encoding="utf-8", errors="strict") as f:
    for line in f:
        rownum += 1
        r = parse_ts(line)
        if r is None: continue
        va, bs, mn, ops = r
        if window_lo <= va <= window_hi:
            rows.append((rownum, va, bs, mn, ops))
emit(f"TSV rows total {rownum} expected 1392706 {'PASS' if rownum==1392706 else 'FAIL'}")
emit(f"windowed rows {len(rows)} lo {window_lo:#x} hi {window_hi:#x}")
assert rownum == 1392706
by_va = {}
for r in rows: by_va.setdefault(r[1], []).append(r)
missing = [a for a in sorted(need) if a not in by_va]
emit(f"unique addressed rows {len(by_va)} target addresses {len(need)} missing {[hex(a) for a in missing]}")
assert not missing

pe = PE.read_bytes()
def pe_bytes(va, n=16): return pe[va-IB:va-IB+n]
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def decode(va, bs, mn, ops):
    raw = bytes.fromhex(bs)
    dec = list(md.disasm(raw, va))
    if not dec: return None
    d = dec[0]
    assert pe_bytes(va, len(raw)) == raw, f"PE mismatch {va:#x}"
    return d

def write_key(d):
    if d.id == 0 or not d.operands: return None
    # destination is last operand for x86 AT&T-ordered capstone? capstone Intel -> first operand is dest for most
    op = d.operands[0]
    if op.type == X86_OP_REG: return f"reg:{op.reg}"
    if op.type == X86_OP_MEM: return memkey(op)
    return None

def is_load_from(d, base_reg, dest_norm):
    if d.mnemonic not in ("mov", "lea", "movzx", "movsx"): return False
    ops = [norm(x) for x in d.op_str.split(",")]
    if not ops or ops[0] != base_reg: return False
    if len(ops) < 2: return False
    return ops[1] == dest_norm

def is_uncond_jmp(d): return d.mnemonic == "jmp" and not d.groups and d.group(0) if False else d.mnemonic == "jmp"

# anchors: verify all cited rows decode and PE bytes match
anchor_fail = 0
for a in sorted(need):
    r = by_va[a][0]
    d = decode(r[1], r[2], r[3], r[4])
    if d is None: anchor_fail += 1
emit(f"PE anchors checked {len(need)} failures {anchor_fail} {'PASS' if anchor_fail==0 else 'FAIL'}")
assert anchor_fail == 0

# Card A strict span recomputation using body row ranges from R326V
emit("=== CARD A STRICT SPAN RECOMPUTE ===")
surv = []
for idx, m in enumerate(strict, 1):
    body_s, body_e = m["body"]
    bodyrows = [r for r in rows if body_s <= r[0] <= body_e]
    # find indices in body
    def find_va(va):
        hits = [i for i,r in enumerate(bodyrows) if r[1]==va]
        assert len(hits)==1, (va, hits)
        return hits[0]
    si, li = find_va(m["store"]), find_va(m["load"])
    span = bodyrows[si+1:li]
    overwrites, rets, jumps = [], [], []
    for r in span:
        d = decode(*(r[1], r[2], r[3], r[4]))
        if d is None: continue
        wk = write_key(d)
        if wk and d.mnemonic not in ("cmp","test","push") and wk == write_key(decode(*(bodyrows[si][1], bodyrows[si][2], bodyrows[si][3], bodyrows[si][4]))):
            overwrites.append(r[1])
        if d.mnemonic == "ret": rets.append(r[1])
        if d.mnemonic == "jmp": jumps.append(r[1])
    # base in indirect operand text
    indr = by_va[m["indirect"]][0]
    indtxt = indr[4]
    base_ok = bool(re.search(r"\[[^\]]*\b" + re.escape(m["base"]) + r"\b", indtxt)) or indtxt.strip().lower() == m["base"]
    ok = not overwrites and not rets and not jumps and base_ok
    if ok: surv.append((idx, m))
    emit(f"A pair {idx} store={m['store']:#x} load={m['load']:#x} ind={m['indirect']:#x} overwrites={len(overwrites)} {[hex(x) for x in overwrites]} ret={len(rets)} jmp={len(jumps)} {[hex(x) for x in jumps]} base_ok={base_ok} {'SURVIVES' if ok else 'DEFEATED'}")
emit(f"A SURVIVES count {len(surv)} indices {[i for i,_ in surv]} {'PASS (H1)' if surv else 'FAIL (H2)'}")

# Card B loose prior-write recompute
VTSTORE = {(0x58e16c,'dword ptr [esp + 0x14]'),(0x58f0e8,'dword ptr [esi]'),(0x59aa1f,'dword ptr [esp + 0x54]'),(0x5e52dc,'dword ptr [esp + 0x7c]'),(0x66a9d6,'dword ptr [ebx]'),(0x66af05,'dword ptr [ebx]'),(0x70960d,'dword ptr [esp + 0x18]')}
emit("=== CARD B LOOSE PRIOR-WRITE RECOMPUTE ===")
counts = {"PRIOR_VTABLE":0,"PRIOR_OTHER":0,"NONE":0}
for idx, m in enumerate(loose, 1):
    body_s, body_e = m["body"]
    bodyrows = [r for r in rows if body_s <= r[0] <= body_e]
    li = next(i for i,r in enumerate(bodyrows) if r[1]==m["load"])
    prior = None
    for r in reversed(bodyrows[:li]):
        d = decode(*(r[1], r[2], r[3], r[4]))
        if d is None: continue
        wk = write_key(d)
        if wk:
            # normalize capstone memory expression to compare with dest_norm - use operand text for exact
            op0 = norm(d.op_str.split(",")[0]) if d.op_str else ""
            if op0 == m["dest"]:
                prior = r; break
    if prior is None:
        cls = "NONE"
    elif (prior[1], m["dest"]) in VTSTORE:
        cls = "PRIOR_VTABLE"
    else:
        cls = "PRIOR_OTHER"
    counts[cls] += 1
    emit(f"B pair {idx} store={m['store']:#x} load={m['load']:#x} dest={m['dest']} prior={(hex(prior[1]) if prior else 'None')} {prior[2] if prior else ''} {prior[3] if prior else ''} {prior[4] if prior else ''} class={cls}")
emit(f"B counts {counts} {'PASS (H2)' if counts['PRIOR_VTABLE']==0 and sum(counts.values())==7 else 'FAIL'}")

# executor artifact format controls
for label, p in (("A_result", A_RES), ("B_summary", B_SUM)):
    b = p.read_bytes()
    emit(f"{label} bytes={len(b)} CR={b.count(bytes([13]))} backtick={b.count(bytes([96]))} {'PASS' if b'\r' not in b and b'`' not in b else 'FAIL'}")

# fake vtable exact-token hit control in the nine bodies
fake = 0
for line in R326V.read_text().splitlines():
    if "0x7eafd" in line: fake += 1
emit(f"fake vtable token occurrences in source evidence {fake}")
OUT.write_text("\n".join(out) + "\n", encoding="utf-8")
print("\n".join(out))
