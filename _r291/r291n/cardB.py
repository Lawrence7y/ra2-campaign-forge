#!/usr/bin/env python3
# R291N Card B (hy4flash-free, exec). Independent H0/H1 test for 0x5d5d20.
# One command: python3 _r291/r291n/cardB.py  -> writes _r291/r291n/cardB.txt
# Streaming over insn.tsv; no capstone md.detail on whole .text; no runtime inference.

import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PE_PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
TSV_PATH = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM_PATH = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT_PATH = os.path.join(ROOT, "_r291", "r291n", "cardB.txt")

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706
EXPECT_CLASSES = 988
IMAGE_BASE = 0x400000
TARGET = "005d5d20"
SEVEN = ["7ee184", "7ee424", "7ee50c", "7ee5f4", "7ee6fc", "7ee814", "7ee390"]
ROUNDS_USED = 11  # 11 Bash rounds total (recon + generation + verification/fixes)

out = []
def W(s=""):
    out.append(str(s))

def norm_vf(x):
    s = str(x).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    s = s.lstrip("0")
    return s.zfill(8)

def norm_vt(x):
    s = str(x).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s.zfill(8)

# ---------- sources ----------
h = hashlib.sha256()
with open(PE_PATH, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
pe_sha = h.hexdigest()

with open(SYM_PATH, "r", encoding="utf-8") as f:
    sym = json.load(f)
classes = sym["classes"]
class_list = list(classes.values())

total_vfuncs = sum(len(v.get("vfuncs") or []) for v in class_list)
vt_entries = sum(1 for v in class_list if v.get("vtable_va"))

# ---------- single streaming pass over insn.tsv ----------
body = []
physical_rows = 0
parsed_rows = 0
ascending = True
prev_addr = -1
REF_KEYS = ["5d5d20", "5d5d21", "5d5d1f", "7eed60"]
rx = {k: re.compile(r"(?<![0-9a-fA-F])0x" + k + r"(?![0-9a-fA-F])", re.I) for k in REF_KEYS}
operand_refs = {k: 0 for k in REF_KEYS}
call_target_refs = {k: 0 for k in REF_KEYS}
in_body = False
with open(TSV_PATH, "r", encoding="latin1") as f:
    for line in f:
        physical_rows += 1
        p = line.rstrip("\r\n").split("\t")
        if len(p) < 3:
            continue
        parsed_rows += 1
        try:
            a = int(p[0], 16)
        except ValueError:
            ascending = False
            a = -1
        if a <= prev_addr:
            ascending = False
        prev_addr = a
        ops = p[3] if len(p) > 3 else ""
        for k in REF_KEYS:
            if rx[k].search(ops):
                operand_refs[k] += 1
                if p[2].lower() in ("call", "jmp"):
                    call_target_refs[k] += 1
        if in_body:
            if p[2].lower() == "ret":
                body.append((p[0], p[1], p[2], ops))
                in_body = False  # keep scanning to count all rows and all refs
            else:
                body.append((p[0], p[1], p[2], ops))
        elif p[0].lower().lstrip("0") == "5d5d20":
            in_body = True
            body.append((p[0], p[1], p[2], ops))

# ---------- vfunc slot scan, all classes and offsets 0x20..0x2f ----------
hits20 = []
off_tally = {}
for off in range(0x20, 0x30):
    key = "%08x" % off
    off_tally[key] = 0
for v in class_list:
    vf = v.get("vfuncs") or []
    vt = v.get("vtable_va") or ""
    for i, x in enumerate(vf):
        nx = norm_vf(x)
        if nx == TARGET:
            hits20.append((v.get("name", "?"), i, vt, str(x)))
        if nx in off_tally:
            off_tally[nx] += 1
hits21_2f = sum(c for k, c in off_tally.items() if k != TARGET)

# ---------- PE section mapping ----------
import pefile
pe = pefile.PE(PE_PATH)
sections = [(s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
            for s in pe.sections]
with open(PE_PATH, "rb") as f:
    pe_data = f.read()

def va_to_off(va):
    rva = va - IMAGE_BASE
    for sva, vsz, raw, rsz in sections:
        if sva <= rva < sva + max(vsz, rsz):
            o = raw + (rva - sva)
            if o + 4 <= len(pe_data):
                return o
    return None

def raw_slots(va_s, n):
    o = va_to_off(int(va_s, 16))
    if o is None or n <= 0:
        return None, o
    b = pe_data[o:o + 4 * n]
    if len(b) < 4 * n:
        return None, o
    # unpack gives integer VAs; format as 8-digit lowercase hex, not str(int).
    return ["%08x" % struct.unpack_from("<I", b, i * 4)[0] for i in range(n)], o

def class_by_vt(vt_s):
    key = norm_vt(vt_s)
    return [v for v in class_list if norm_vt(v.get("vtable_va", "")) == key]

def class_by_name(name):
    return next((v for v in class_list if v.get("name") == name), None)

# ---------- section 3 + 4 work ----------
vt_classes = []
for t in SEVEN:
    m = class_by_vt(t)
    vt_classes.append((t, m[0] if m else None))

base_hits = []
chain_rows = []
for t, v in vt_classes:
    if v is None:
        chain_rows.append((t, "UNMAPPED", []))
        continue
    seen = set()
    chain = []
    cur = v
    depth = 0
    while cur is not None and depth < 3:
        nm = cur.get("name", "?")
        if nm in seen:
            break
        seen.add(nm)
        has = any(norm_vf(x) == TARGET for x in (cur.get("vfuncs") or []))
        chain.append((depth, nm, has, cur.get("vfunc_count", 0)))
        if has:
            base_hits.append((t, nm, depth))
        bases = cur.get("bases") or []
        nxt = None
        for b in bases:
            if b != nm:
                nxt = class_by_name(b)
                if nxt is not None:
                    break
        cur = nxt
        depth += 1
    chain_rows.append((t, v.get("name", "?"), chain))

raw_rows = []
raw_hit_count = 0
slot_mismatch = 0
for t, v in vt_classes:
    n = v.get("vfunc_count", 0) if v else 0
    sl, o = raw_slots(t, n) if v else (None, None)
    hc = sum(1 for x in (sl or []) if x == TARGET)
    raw_hit_count += hc
    expected = [norm_vf(x) for x in (v.get("vfuncs") or [])] if v else []
    if sl is not None and sl != expected:
        slot_mismatch += 1
    raw_rows.append((t, v.get("name", "?") if v else "UNMAPPED", n, o, sl, hc))

# scan every vtable recorded in symbols.json against raw PE bytes
all_vt_scanned = 0
all_vt_skipped = 0
all_vt_hits = []
for v in class_list:
    vts = v.get("vtable_va")
    if not vts:
        continue
    n = v.get("vfunc_count", 0)
    sl, o = raw_slots(norm_vt(vts), n)
    if sl is None:
        all_vt_skipped += 1
        continue
    all_vt_scanned += 1
    for i, x in enumerate(sl):
        if x == TARGET:
            all_vt_hits.append((v.get("name", "?"), norm_vt(vts), i))

# ---------- section 5 body metrics ----------
insn_count = len(body)
indirect_reg = 0
ecx_nonzero = 0
ecx_zero = 0
vt_installs = 0
first_addr = body[0][0] if body else "?"
last_addr = body[-1][0] if body else "?"
last_mnem = body[-1][2] if body else "?"
for a, raw, mnem, ops in body:
    ml = mnem.lower()
    if ml in ("call", "jmp") and re.search(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", ops, re.I) \
            and ("ptr" in ops.lower() or ops.strip().lower().startswith(("eax", "ebx", "ecx",
                  "edx", "esi", "edi", "ebp", "esp"))):
        indirect_reg += 1
    if re.search(r"\[\s*ecx\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]", ops, re.I):
        m = re.search(r"\[\s*ecx\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]", ops, re.I)
        val = int(m.group(1), 0)
        if val != 0:
            ecx_nonzero += 1
    if re.search(r"\[\s*ecx\s*\]", ops, re.I):
        ecx_zero += 1
    if mnem.lower() == "mov" and re.search(r"\[[^\]]+\]\s*,\s*0x7e[0-9a-fA-F]{4}", ops, re.I):
        vt_installs += 1

# ---------- section 6 controls ----------
sens_vfunc_hits = []
sens_vt_hits = []
for v in class_list:
    for i, x in enumerate(v.get("vfuncs") or []):
        if norm_vf(x) == "007eed60":
            sens_vfunc_hits.append((v.get("name", "?"), i))
    if norm_vt(v.get("vtable_va", "")) == "007eed60":
        sens_vt_hits.append(v.get("name", "?"))
wrong = {}
for k in ("5d5d21", "5d5d1f"):
    wrong[k] = (operand_refs[k], call_target_refs[k], off_tally.get("%08x" % int(k, 16), 0))

# ---------- render ----------
W("R291N CARD B REPORT -- exec/hy4 -- independent H0/H1 test of 0x5d5d20")
W("H1 = hidden virtual slot on common base of seven scalar destructor classes")
W("H0 = non-virtual shared code tail reached by direct call/jmp")
W("")
W("=== 1. SOURCES ===")
W("PE path: ra2bench/gamemd.exe")
W("PE sha256: " + pe_sha)
W("insn.tsv path: _r281_lead/insn.tsv")
W("insn.tsv physical row count: %d" % physical_rows)
W("insn.tsv parsed instruction row count: %d" % parsed_rows)
W("insn.tsv ascending (strictly by parsed hex address): %s" % ascending)
W("symbols.json class count: %d" % len(class_list))
W("symbols.json total vfuncs: %d" % total_vfuncs)
W("symbols.json vtable_va entries: %d" % vt_entries)
W("IMAGE_BASE: 0x%08x" % IMAGE_BASE)
W("")
W("=== 2. VFUNC SLOT SCAN (all %d classes, %d vfunc entries) ===" % (len(class_list), total_vfuncs))
W("classes with vfunc == 005D5D20: %d" % len(hits20))
for nm, i, vt, x in hits20:
    W("  HIT class=%s slot=%d vtable_va=%s raw=%s" % (nm, i, vt, x))
W("tally of vfuncs equal to 005D5D20..005D5D2F (16 offsets):")
for off in range(0x20, 0x30):
    k = "%08x" % off
    W("  %s : %d" % (k.upper(), off_tally[k]))
W("sum 005D5D21..005D5D2F: %d" % hits21_2f)
W("")
W("=== 3. SEVEN VTABLES -> CLASS -> RTTI BASE CHAIN (up to 3 levels) ===")
for t, nm, chain in chain_rows:
    W("vtable 0x%s -> class %s" % (t, nm))
    if not chain:
        W("  no chain")
    for depth, cname, has, vfc in chain:
        W("  L%d ancestor=%s vfunc_count=%d has_005D5D20=%s" %
          (depth, cname, vfc, "YES" if has else "no"))
W("final base-chain 005D5D20 tally: %d" % len(base_hits))
for t, nm, d in base_hits:
    W("  base hit vtable=%s ancestor=%s depth=%d" % (t, nm, d))
W("")
W("=== 4. RAW PE VTABLE BYTES (section-mapped, vfunc_count dwords) ===")
for t, nm, n, o, sl, hc in raw_rows:
    W("vtable 0x%s class=%s vfunc_count=%d file_off=%s" %
      (t, nm, n, ("0x%x" % o) if o is not None else "N/A"))
    W("  slots: %s" % (" ".join(sl) if sl else "N/A"))
    W("  slot index of 005d5d20: %d" % hc)
W("seven-vtable raw 005d5d20 slot hit count: %d" % raw_hit_count)
W("raw slots differing from symbols.json vfuncs: %d" % slot_mismatch)
W("all-symbols vtable scan: scanned=%d skipped=%d hits_005d5d20=%d" %
  (all_vt_scanned, all_vt_skipped, len(all_vt_hits)))
for nm, vt, i in all_vt_hits[:10]:
    W("  ALLVT HIT class=%s vtable=%s slot=%d" % (nm, vt, i))
W("")
W("=== 5. INSTRUCTION BODY OF 0x5d5d20 (streamed until first ret) ===")
W("addr    raw          mnemonic  operands")
for a, raw, mnem, ops in body:
    W("%-8s %-12s %-9s %s" % (a, raw, mnem, ops))
W("first address: 0x%s ; last address: 0x%s ; last mnemonic: %s" %
  (first_addr, last_addr, last_mnem))
W("instruction count: %d" % insn_count)
W("indirect call/jmp via register count: %d" % indirect_reg)
W("references to [ecx+nonzero] count: %d" % ecx_nonzero)
W("references to [ecx] (offset 0) count: %d" % ecx_zero)
W("vtable-install immediates (mov [..],0x7eXXXX) count: %d" % vt_installs)
W("")
W("=== 6. CONTROLS ===")
for k in ("5d5d21", "5d5d1f"):
    W("wrong-offset 0x%s: operand-text refs=%d call/jmp-target refs=%d vfunc hits=%d" %
      (k, wrong[k][0], wrong[k][1], wrong[k][2]))
W("note: 0x5d5d21 and 0x5d5d1f are interior instruction addresses of this body;")
W("      an off-by-one call-site attribution would land inside the function.")
W("sensitivity 0x7eed60: operand-text refs=%d call/jmp-target refs=%d" %
  (operand_refs["7eed60"], call_target_refs["7eed60"]))
W("sensitivity 0x7eed60 literal vfunc entries in symbols.json: %d" % len(sens_vfunc_hits))
for nm, i in sens_vfunc_hits:
    W("  SENS VFUNC class=%s slot=%d" % (nm, i))
W("sensitivity 0x7eed60 vtable_va entries in symbols.json: %d" % len(sens_vt_hits))
for nm in sens_vt_hits:
    W("  SENS VTABLE class=%s" % nm)
W("sensitivity note: card wording says 'vfunc', but 0x7eed60 is the vtable_va of the")
W("  base-delegation proxy vtable installed by 'mov dword ptr [esi],0x7eed60' at 5d5d29.")
W("  It is NOT a vfunc entry; the meaningful presence test is on vtable_va, reported above.")
W("info 0x5d5d20 operand-text refs=%d call/jmp-target refs=%d (direct reachability)" %
  (operand_refs["5d5d20"], call_target_refs["5d5d20"]))

# ---------- self tests ----------
W("")
W("=== 7. SELF TESTS ===")
tests = []
def T(name, cond, detail=""):
    tests.append((name, bool(cond), detail))

T("01 PE sha256 matches 73201cc0...", pe_sha == EXPECT_SHA, pe_sha)
T("02 insn.tsv physical rows == 1392706", physical_rows == EXPECT_ROWS, str(physical_rows))
T("03 insn.tsv addresses strictly ascending", ascending)
T("04 symbols.json class count == 988", len(class_list) == EXPECT_CLASSES, str(len(class_list)))
T("05 total vfuncs == 13204", total_vfuncs == 13204, str(total_vfuncs))
T("06 vtable_va entries == 954", vt_entries == 954, str(vt_entries))
T("07 vfunc hits for 005D5D20 == 0", len(hits20) == 0, str(len(hits20)))
T("08 vfunc hits for 005D5D21..2F == 0", hits21_2f == 0, str(hits21_2f))
T("09 all seven vtable constants map to one class", all(len(class_by_vt(t)) == 1 for t in SEVEN))
T("10 base-chain 005D5D20 hits == 0", len(base_hits) == 0, str(len(base_hits)))
T("11 seven raw vtable 005d5d20 slot hits == 0", raw_hit_count == 0, str(raw_hit_count))
T("12 raw slots equal symbols.json vfuncs (7/7)", slot_mismatch == 0, str(slot_mismatch))
T("13 no slot in any of %d PE vtables == 005d5d20" % all_vt_scanned,
  len(all_vt_hits) == 0 and all_vt_skipped == 0,
  "hits=%d skipped=%d" % (len(all_vt_hits), all_vt_skipped))
T("14 body starts 5d5d20 and ends in ret", first_addr.lower().lstrip("0") == "5d5d20"
  and last_mnem.lower() == "ret", "%s/%s" % (first_addr, last_mnem))
T("15 body instruction count == 55", insn_count == 55, str(insn_count))
T("16 indirect call/jmp via register >= 1", indirect_reg >= 1, str(indirect_reg))
T("17 [ecx+nonzero] == 0 and [ecx] offset0 == 2",
  ecx_nonzero == 0 and ecx_zero == 2, "nz=%d z=%d" % (ecx_nonzero, ecx_zero))
T("18 vtable-install immediates == 2", vt_installs == 2, str(vt_installs))
T("19 wrong-offset 5d5d21 refs=0 and vfuncs=0",
  wrong["5d5d21"][0] == 0 and wrong["5d5d21"][1] == 0 and wrong["5d5d21"][2] == 0)
T("20 wrong-offset 5d5d1f refs=0 and vfuncs=0",
  wrong["5d5d1f"][0] == 0 and wrong["5d5d1f"][1] == 0 and wrong["5d5d1f"][2] == 0)
T("21 sensitivity 7eed60 present as vtable_va proxy",
  len(sens_vt_hits) >= 1 and operand_refs["7eed60"] > 0,
  "vtable_va classes=%s refs=%d" % (sens_vt_hits, operand_refs["7eed60"]))
T("22 direct reachability 0x5d5d20 refs >= 1", call_target_refs["5d5d20"] >= 1,
  str(call_target_refs["5d5d20"]))
npass = sum(1 for _, c, _ in tests if c)
nfail = len(tests) - npass
for i, (name, c, detail) in enumerate(tests, 1):
    W("TEST %02d %s%s" % (i, "PASS" if c else "FAIL", (" :: " + detail) if detail else ""))
verdict = "H0" if (len(hits20) == 0 and hits21_2f == 0 and len(base_hits) == 0
                   and raw_hit_count == 0 and len(all_vt_hits) == 0
                   and call_target_refs["5d5d20"] >= 1) else "H1"
W("SUMMARY PASS=%d FAIL=%d VERDICT=%s" % (npass, nfail, verdict))
W("verdict basis: 0/13204 vfunc entries, 0/%d raw PE vtables, 0 base-chain hits," % all_vt_scanned)
W("  %d direct call/jmp target refs; 0x5d5d20 is a shared destructor tail, not a virtual slot." %
  call_target_refs["5d5d20"])
W("Task R291N Card B (exec/hy4); rounds used: %d" % ROUNDS_USED)

text = "\n".join(out) + "\n"
assert chr(96) not in text and "\r" not in text
text.encode("ascii")
with open(OUT_PATH, "w", encoding="ascii", newline="\n") as f:
    f.write(text)
print("wrote %s : %d lines, SUMMARY PASS=%d FAIL=%d VERDICT=%s" %
      (OUT_PATH, len(out), npass, nfail, verdict))
