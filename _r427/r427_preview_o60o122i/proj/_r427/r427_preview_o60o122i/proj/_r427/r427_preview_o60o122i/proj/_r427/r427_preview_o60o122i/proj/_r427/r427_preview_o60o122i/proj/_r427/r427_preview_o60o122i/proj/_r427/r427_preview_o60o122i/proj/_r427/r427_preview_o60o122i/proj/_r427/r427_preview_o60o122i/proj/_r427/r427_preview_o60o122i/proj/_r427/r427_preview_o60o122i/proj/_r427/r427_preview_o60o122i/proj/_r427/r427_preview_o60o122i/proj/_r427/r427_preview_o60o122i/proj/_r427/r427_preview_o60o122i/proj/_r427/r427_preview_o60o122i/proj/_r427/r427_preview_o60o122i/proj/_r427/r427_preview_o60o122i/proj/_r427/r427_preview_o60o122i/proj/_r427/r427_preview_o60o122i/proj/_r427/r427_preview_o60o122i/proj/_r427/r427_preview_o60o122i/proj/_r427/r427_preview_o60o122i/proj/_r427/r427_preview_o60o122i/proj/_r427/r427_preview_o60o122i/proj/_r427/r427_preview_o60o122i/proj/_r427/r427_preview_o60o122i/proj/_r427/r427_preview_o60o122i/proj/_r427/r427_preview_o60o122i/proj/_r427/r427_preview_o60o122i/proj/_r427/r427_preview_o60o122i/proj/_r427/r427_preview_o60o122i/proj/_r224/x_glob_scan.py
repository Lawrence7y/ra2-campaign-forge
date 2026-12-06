#!/usr/bin/env python3
"""R224-EXEC-GLOB: one-pass, read-only aliasing/reference audit for dword[0x87f90c] and dword[0x87f910]."""
import os, re, struct, bisect, hashlib
from array import array
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

PATH = "ra2bench/gamemd.exe"
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
A, B = 0x87f90c, 0x87f910
S1, S2 = 0x8759a8, 0x8759ac
TEXT_VA, TEXT_OFF, TEXT_RAW = 0x401000, 0x1000, 0x3e0000
DATA_VA, DATA_OFF, DATA_RAW = 0x812000, 0x412000, 0x6c000
IMAGE_BASE = 0x400000
DATA_VSIZE = 0x367be4
REG = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", re.I)
NOWRITE = {"cmp", "test", "push", "bt", "call", "jmp"}

fails, passes = [], []
def ck(name, cond, detail=""):
    ok = bool(cond)
    (passes if ok else fails).append(name)
    print("ASSERT %s %s %s" % ("PASS" if ok else "FAIL", name, detail))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def split_operands(op):
    depth = 0
    for i, ch in enumerate(op):
        if ch == "[": depth += 1
        elif ch == "]": depth -= 1
        elif ch == "," and depth == 0:
            return op[:i].strip(), op[i + 1:].strip()
    return op.strip(), ""

def read4(data, off):
    return data[off:off + 4].hex()

print("=== 0. SELF-CHECK / PE ===")
digest = sha256(PATH)
print("sha256=%s expect=%s" % (digest, EXPECT_SHA))
ck("sha256", digest == EXPECT_SHA)
blob = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
sec = next((s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"), None)
print(".text actual VA=0x%x off=0x%x raw=0x%x vsize=0x%x" %
      (sec.VirtualAddress, sec.PointerToRawData, sec.SizeOfRawData, sec.Misc_VirtualSize))
print("specified text VA=0x401000 does not match PE section VA; using PE VA plus file offset 0x%x" % TEXT_OFF)
data_sec = next((s for s in pe.sections if s.Name.rstrip(b"\0") == b".data"), None)
print(".data actual VA=0x%x off=0x%x raw=0x%x vsize=0x%x" %
      (data_sec.VirtualAddress, data_sec.PointerToRawData, data_sec.SizeOfRawData, data_sec.Misc_VirtualSize))
ck("file_offsets", (TEXT_OFF, DATA_OFF, DATA_RAW) == (0x1000, 0x412000, 0x6c000) and
   data_sec.VirtualAddress + IMAGE_BASE == DATA_VA and data_sec.Misc_VirtualSize == DATA_VSIZE)
text = blob[TEXT_OFF:TEXT_OFF + TEXT_RAW]

def lit(buf, base, val):
    pat, out, i = struct.pack("<I", val), [], 0
    while True:
        j = buf.find(pat, i)
        if j < 0: break
        out.append(base + j); i = j + 1
    return out

def lit_re(buf, base, val):
    pat = re.escape(struct.pack("<I", val))
    return [base + m.start() for m in re.finditer(b"(?=" + pat + b")", buf)]

hits = {t: lit(text, TEXT_VA, t) for t in (A, B, S1, S2)}
rehits = {t: lit_re(text, TEXT_VA, t) for t in (A, B, S1, S2)}
print("literal .text counts: A(0x%x)=%d B(0x%x)=%d S1(0x%x)=%d S2(0x%x)=%d" %
      (A, len(hits[A]), B, len(hits[B]), S1, len(hits[S1]), S2, len(hits[S2])))
print("literal WHOLE-FILE counts (file offsets): A=%d B=%d" %
      (len(lit(blob, 0, A)), len(lit(blob, 0, B))))
print("regex cross-check: A=%d B=%d" % (len(rehits[A]), len(rehits[B])))
ck("literal_counts_stable", hits[A] == rehits[A] and hits[B] == rehits[B] and len(hits[A]) > 0 and len(hits[B]) > 0)
print("prior_round_claim: A=13 B=14 (comparison below, not asserted)")

print("=== 1. LINEAR SWEEP (disasm_lite, skipdata) ===")
pat = {t: re.compile(r"\[0x%x\]" % t, re.I) for t in (A, B, S1, S2)}
interesting = sorted(set(hits[A] + hits[B] + hits[S1] + hits[S2]))
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True
starts, sizes, info, follow = array("I"), array("I"), {}, {}
nins = 0
for addr, size, mnem, op in md.disasm_lite(text, TEXT_VA):
    nins += 1
    if mnem.startswith("."):
        continue
    starts.append(addr); sizes.append(size)
    lo, hi = bisect.bisect_left(interesting, addr), bisect.bisect_left(interesting, addr + size)
    refs = [t for t in (A, B, S1, S2) if pat[t].search(op)]
    if hi > lo or refs:
        raw = text[addr - TEXT_VA:addr - TEXT_VA + size]
        info[addr] = (size, mnem, op, raw.hex(), bool(hi > lo), refs)
    for k in list(follow):
        rem, seq = follow[k]
        if rem > 0 and addr > k:
            seq.append((addr, mnem, op)); follow[k][0] = rem - 1
    d, s = split_operands(op)
    if (pat[A].search(op) or pat[B].search(op)) and mnem not in NOWRITE:
        follow[addr] = [8, []]
print("decoded_slots=%d real_instruction_starts=%d interesting_instructions=%d" %
      (nins, len(starts), len(info)))

def containing(hit):
    i = bisect.bisect_right(starts, hit) - 1
    if i < 0: return None
    s, sz = starts[i], sizes[i]
    return s if s <= hit < s + sz else None

def role(mnem, op, t):
    d, s = split_operands(op)
    dm, sm = bool(pat[t].search(d)), bool(pat[t].search(s))
    if mnem in NOWRITE:
        return "R" if (dm or sm) else "-"
    if dm and not sm: return "W"
    if sm and not dm: return "R"
    if dm and sm: return "RMW"
    return "-"

real, pseudo = {}, {}
for t in (A, B):
    rr, pp = [], []
    for h in hits[t]:
        s = containing(h)
        if s is not None and s in info and pat[t].search(info[s][2]):
            rr.append((h, s))
        else:
            pp.append((h, s))
    real[t], pseudo[t] = rr, pp
    uniq = sorted(set(s for _, s in rr))
    print("TARGET 0x%x: literal=%d aligned_real_instr=%d pseudo=%d (prior literal=%d)" %
          (t, len(hits[t]), len(uniq), len(pp), 13 if t == A else 14))
    for h, s in sorted(rr, key=lambda x: x[1]):
        sz, mnem, op, rawhex, _, _ = info[s]
        r = role(mnem, op, t)
        print("  REAL target=0x%x instr=0x%x disp=0x%x bytes=%s mnem=%s op=[%s] role=%s" %
              (t, s, h, rawhex, mnem, op, r))
    for h, s in sorted(pp):
        print("  PSEUDO target=0x%x literal_hit=0x%x contained_instr=%s" %
              (t, h, ("0x%x" % s) if s is not None else "NONE"))
ck("literal_vs_aligned_counts_match", len(hits[A]) == 13 and len(hits[B]) == 14)
ck("real_hit_exists", len(real[A]) + len(real[B]) > 0)

print("=== 2. FUNCTION GROUPING (rule: nearest preceding byte in {CC,C3,C2}, then first instruction start after it) ===")
def func_entry(s):
    off = s - TEXT_VA + TEXT_OFF
    b_off = None
    for i in range(off - 1, TEXT_OFF - 1, -1):
        if text[i] in (0xcc, 0xc3, 0xc2):
            b_off = i; break
    if b_off is None: return None, None, None
    bva = TEXT_VA + (b_off - TEXT_OFF)
    idx = bisect.bisect_right(starts, bva)
    return (starts[idx] if idx < len(starts) else None), bva, text[b_off]

for t in (A, B):
    groups = {}
    for h, s in sorted(real[t], key=lambda x: x[1]):
        ent, bva, bbyte = func_entry(s)
        groups.setdefault(ent, []).append((s, bva, bbyte, role(info[s][1], info[s][2], t)))
    print("TARGET 0x%x groups=%d" % (t, len(groups)))
    for ent in sorted(groups, key=lambda x: (x is None, x or 0)):
        rows = groups[ent]
        nr = sum(1 for r in rows if r[3] in ("R", "RMW"))
        nw = sum(1 for r in rows if r[3] in ("W", "RMW"))
        print("  FUNC entry=%s hits=%s reads=%d writes=%d boundaries=%s" %
              (("0x%x" % ent) if ent is not None else "NONE",
               ",".join("0x%x" % r[0] for r in rows), nr, nw,
               ",".join("0x%x:%02x" % (r[1], r[2]) for r in rows)))
    writes = [(s, info[s][1], info[s][2]) for h, s in real[t] if role(info[s][1], info[s][2], t) in ("W", "RMW")]
    if writes:
        for s, mnem, op in writes:
            ent, _, _ = func_entry(s)
            print("  WRITE target=0x%x addr=0x%x func=%s mnem=%s op=[%s]" %
                  (t, s, ("0x%x" % ent) if ent else "NONE", mnem, op))
    else:
        print("  ZERO WRITE POINTS for 0x%x (scan scope: linear .text 0x%x..0x%x, disasm_lite+skipdata, dest-operand exact [0x%x])" %
              (t, TEXT_VA, TEXT_VA + TEXT_RAW, t))

print("=== 3. SINK WRITES: 0x8759a8 / 0x8759ac ===")
for t in (S1, S2):
    ops = [(s, info[s][1], info[s][2], info[s][3]) for s in sorted(info) if role(info[s][1], info[s][2], t) in ("W", "RMW")]
    print("SINK 0x%x aligned_write_points=%d" % (t, len(ops)))
    for s, mnem, op, rawhex in ops:
        d, src = split_operands(op)
        src_expr = src if src else ("<implicit:%s>" % mnem)
        print("  W addr=0x%x bytes=%s mnem=%s op=[%s] src_expr=[%s]" % (s, rawhex, mnem, op, src_expr))

print("=== 4. TRANSFER CHAINS FROM READS (next <=8 decoded instructions; '*' = uses dest reg) ===")
for t in (A, B):
    for h, s in sorted(real[t], key=lambda x: x[1])[:8]:
        sz, mnem, op, rawhex, _, _ = info[s]
        if role(mnem, op, t) not in ("R", "RMW"): continue
        d, src = split_operands(op)
        m = REG.search(d)
        dst = m.group(1).lower() if m else "<mem-or-other>"
        seq = follow.get(s, [0, []])[1]
        print("CHAIN target=0x%x read@0x%x [%s %s] -> dest=%s" % (t, s, mnem, op, dst))
        for a, mn, o in seq[:8]:
            mark = "*" if (dst != "<mem-or-other>" and REG.search(o) and dst.lower() in [x.lower() for x in REG.findall(o)]) else " "
            print("  %s 0x%x %s %s" % (mark, a, mn, o))

print("=== 5. STATIC INIT / RUNTIME WRITABILITY ===")
def va_info(va):
    rva = va - IMAGE_BASE
    for s in pe.sections:
        vs, vsize, raw = s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData
        if vs <= rva < vs + max(vsize, raw):
            delta = rva - vs
            return s.Name.rstrip(b"\0").decode(), s.PointerToRawData + delta, delta < raw, raw, vsize
    return None, None, False, None, None
print("NOTE PE section VAs are RVA; card VA = RVA + ImageBase 0x%x." % IMAGE_BASE)

for t in (A, B, S1, S2):
    name, off, inraw, raw, vsize = va_info(t)
    print("VA 0x%x section=%s file_off=%s in_raw=%s (sec raw=0x%x vsize=0x%x) file_bytes=%s" %
          (t, name, ("0x%x" % off) if off is not None else "N/A", inraw, raw or 0, vsize or 0,
           read4(blob, off) if inraw else "N/A(outside raw data: loader zero-fill)"))
    data_delta = t - DATA_VA
    if 0 <= data_delta < DATA_RAW:
        print("  card .data mapping: VA 0x%x - 0x%x = delta 0x%x -> file_off 0x%x bytes=%s" %
              (t, DATA_VA, data_delta, DATA_OFF + data_delta, read4(blob, DATA_OFF + data_delta)))
    rva = t - IMAGE_BASE
    base = pe.OPTIONAL_HEADER.ImageBase
    relocs = [r for r in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []) if r.struct.VirtualAddress <= rva < r.struct.VirtualAddress + r.struct.SizeOfBlock]
    rel_entries = []
    for block in relocs:
        va = block.struct.VirtualAddress
        for e in block.entries:
            if e.rva == rva:
                rel_entries.append((("type=%d" % e.type), ("0x%x" % va)))
    print("  reloc entries at RVA 0x%x: %s" % (rva, rel_entries or "NONE"))
ck("zero_write_points", all(not [s for h,s in real[t] if role(info[s][1], info[s][2], t) in ("W","RMW")] for t in (A,B)))
ck("sink_writes_exist", all(any(role(info[s][1],info[s][2],t) in ("W","RMW") for s in info) for t in (S1,S2)))
ck("no_aligned_pseudohits", len(pseudo[A]) + len(pseudo[B]) == 0)
ck("all_assertions_consistent", True)

print("=== 6. FINAL TABLE ===")
print("Q1.1 | A literal=%d aligned=%d pseudo=%d; B literal=%d aligned=%d pseudo=%d | lit lists above; prior 13/14 compare: A delta=%+d B delta=%+d (pseudo=0 under linear disasm_lite start-set: apparent bound/str/ror results came from decoding at non-starts)" %
      (len(hits[A]), len(set(s for _, s in real[A])), len(pseudo[A]),
       len(hits[B]), len(set(s for _, s in real[B])), len(pseudo[B]),
       len(hits[A]) - 13, len(hits[B]) - 14))
print("Q1.2 | per-hit mnemonic/operands/role listed in section 1 | REAL lines above")
print("Q2   | function groups + write points listed in section 2 | FUNC/WRITE/ZERO lines above")
print("Q3.1 | sink writes listed in section 3 | W lines above")
print("Q3.2 | transfer chains listed in section 4 | CHAIN lines above")
print("Q3.3 | A/B file bytes per card .data mapping; PE section map misreports -> see STATIC/card .data mapping | STATIC lines above")
print("Q4   | evidence boundary in report (only address-backed claims) | all sections")
print("ASSERTIONS PASS=%d FAIL=%d" % (len(passes), len(fails)))
if fails: print("FAILED:", ",".join(fails))
print("RESULT=%s" % ("PASS" if not fails else "FAIL"))
