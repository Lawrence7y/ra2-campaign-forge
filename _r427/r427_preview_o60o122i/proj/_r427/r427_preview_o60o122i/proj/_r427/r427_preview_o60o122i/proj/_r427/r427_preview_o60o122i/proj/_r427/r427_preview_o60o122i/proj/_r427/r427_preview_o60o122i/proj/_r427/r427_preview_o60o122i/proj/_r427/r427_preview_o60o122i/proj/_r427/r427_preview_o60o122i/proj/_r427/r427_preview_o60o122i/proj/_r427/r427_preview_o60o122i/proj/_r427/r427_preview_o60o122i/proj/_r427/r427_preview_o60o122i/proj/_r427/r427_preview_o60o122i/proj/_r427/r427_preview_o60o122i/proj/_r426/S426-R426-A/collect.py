#!/usr/bin/env python3
"""S426-R426-A one-shot static forensics for 0x47a9d0 return-value dataflow.

All evidence production happens in this single script; run once, write EVIDENCE.md.
No gamemd.exe execution, no runtime inference, no symbol/name guessing.
"""
import hashlib
import os
import re
import sys
import time

import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32)
from capstone.x86 import (X86_OP_REG, X86_OP_MEM, X86_REG_EAX, X86_REG_ECX,
                          X86_REG_ESP)

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r426/S426-R426-A"
EVID = os.path.join(OUTDIR, "EVIDENCE.md")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
A9D0 = 0x47A9D0
AF10 = 0x47AF10
AE10 = 0x47AE10
SLICE = 0x180
WIN_LO = 0x60
TRACE = 0x100

LINES = []
def O(s=""):
    LINES.append(str(s))
    print(s)

def hx(b):
    return b.hex()

def eax_fam():
    names = ("X86_REG_EAX", "X86_REG_AX", "X86_REG_AL", "X86_REG_AH")
    import capstone.x86 as cx
    return {getattr(cx, n) for n in names if hasattr(cx, n)}
EAX_SET = eax_fam()

# ---------- load / verify ----------
t0 = time.time()
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
O("=== [0] IMAGE / SHA256 ===")
O("path: %s" % EXE)
O("size: %d bytes" % len(data))
O("sha256: %s" % sha)
O("expected: %s" % EXPECT_SHA)
O("SHA_MATCH: %s" % (sha == EXPECT_SHA))
if sha != EXPECT_SHA:
    O("FATAL: sha256 mismatch; aborting")
    sys.exit(2)

pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    nm = s.Name.decode("latin-1").rstrip("\x00")
    secs.append((nm, IB + s.VirtualAddress, s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))
O("ImageBase: 0x%x  Entry: 0x%x" % (IB, pe.OPTIONAL_HEADER.AddressOfEntryPoint))
O("=== [0b] SECTION TABLE ===")
for nm, va, vs, ro, rs in secs:
    O("  %-10s VA=0x%08x VS=0x%x RAW=0x%x RS=0x%x" % (nm, va, vs, ro, rs))

def va2off(va):
    for nm, sva, vs, ro, rs in secs:
        d = va - sva
        if 0 <= d < rs:
            return ro + d
        if 0 <= d < vs:
            return None  # zero-fill tail, not backed by raw bytes
    return None

def off2va(off):
    for nm, sva, vs, ro, rs in secs:
        d = off - ro
        if 0 <= d < rs:
            return sva + d
    return None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False

# ---------- [1] coarse E8 scan (bytes.find based, no detail) ----------
O("")
O("=== [1] COARSE E8 DIRECT-CALL SCAN (.text raw, detail=False) ===")
text = None
for nm, sva, vs, ro, rs in secs:
    if nm == ".text":
        text = (sva, ro, rs, data[ro:ro + rs])
        break
if text is None:
    O("FATAL: .text not found")
    sys.exit(2)
tva, tro, trs, tbuf = text
site_a9d0 = []
site_af10 = []
pos = 0
scan_n = 0
while True:
    i = tbuf.find(b"\xe8", pos)
    if i < 0 or i + 5 > trs:
        break
    rel = int.from_bytes(tbuf[i + 1:i + 5], "little", signed=True)
    call_va = tva + (i - 0)  # tva corresponds to tbuf offset 0
    tgt = (call_va + 5 + rel) & 0xFFFFFFFF
    scan_n += 1
    if tgt == A9D0:
        site_a9d0.append((call_va, hx(tbuf[i:i + 5]), tro + i))
    if tgt == AF10:
        site_af10.append((call_va, hx(tbuf[i:i + 5]), tro + i))
    pos = i + 1
O("E8 opcodes scanned: %d" % scan_n)
O("->0x47a9d0 direct call sites: N=%d" % len(site_a9d0))
for k, (v, b, off) in enumerate(site_a9d0):
    O("  [%02d] 0x%08x  E8=%s  fileoff=0x%x" % (k, v, b, off))
O("->0x47af10 direct call sites: N=%d" % len(site_af10))
for k, (v, b, off) in enumerate(site_af10):
    O("  [%02d] 0x%08x  E8=%s" % (k, v, b))
SITES = [v for v, b, off in site_a9d0]

# ---------- helpers ----------
def disasm_window(start_va, max_bytes):
    off = va2off(start_va)
    if off is None:
        return []
    code = data[off:off + max_bytes]
    out = []
    for ins in md.disasm(code, start_va):
        out.append(ins)
        if ins.mnemonic in ("ret", "retf", "int3"):
            break
        if (ins.address + ins.size - start_va) >= max_bytes:
            break
    return out

def op_is_eax(op):
    return op.type == X86_OP_REG and op.reg in EAX_SET

def _op_regs(op):
    if op.type == X86_OP_REG:
        return {op.reg}
    if op.type == X86_OP_MEM:
        return {r for r in (op.mem.base, op.mem.index) if r != 0}
    return set()

# mnemonic families where operand[0] is a pure destination (not read-modify-write)
_DST0 = {"mov", "movzx", "movsx", "lea", "pop", "movaps", "movd", "movq",
         "cmovz", "cmovnz", "cmove", "cmovne", "setz", "setnz", "sete", "setne"}
_RMW0 = {"add", "sub", "and", "or", "xor", "adc", "sbb", "inc", "dec",
         "shl", "shr", "sar", "rol", "ror", "imul", "neg", "not", "xchg"}
_SRC_ONLY = {"cmp", "test", "push"}

def insn_eax_read(ins):
    """EAX appears in an implicit read OR as a source operand.

    Source operands = all operands except operand[0] for _DST0/_RMW0 families;
    for push/cmp/test all operands; for other families all operands.
    """
    if EAX_SET.intersection(set(ins.regs_read)):
        return True
    ops = ins.operands
    m = ins.mnemonic
    if m in _SRC_ONLY:
        idxs = range(len(ops))
    elif m in _DST0 or m in _RMW0:
        idxs = range(1, len(ops))
    else:
        idxs = range(len(ops))
    for k in idxs:
        if EAX_SET.intersection(_op_regs(ops[k])):
            return True
    return False

def insn_eax_write(ins):
    """EAX is a destination: operand[0] is EAX for a write family, or implicit."""
    if EAX_SET.intersection(set(ins.regs_write)):
        return True
    ops = ins.operands
    m = ins.mnemonic
    if m in _DST0 or m in _RMW0:
        return bool(ops) and bool(EAX_SET.intersection(_op_regs(ops[0])))
    return False

def insn_ecx_write(ins):
    if 92 in set(ins.regs_write):
        return True
    ops = ins.operands
    if ins.mnemonic in _DST0 or ins.mnemonic in _RMW0:
        return bool(ops) and ops[0].type == X86_OP_REG and ops[0].reg == 92
    return False

def classify(ins):
    """Return list of consumption tags for the return value."""
    tags = []
    m = ins.mnemonic
    if m == "mov" and len(ins.operands) == 2:
        d, s = ins.operands
        if d.type == X86_OP_REG and d.reg == 92 and op_is_eax(s):
            tags.append("mov ecx,eax")
        if d.type == X86_OP_MEM and d.mem.base == X86_REG_ESP and op_is_eax(s):
            idx = "" if d.mem.index == 0 else "+idx"
            tags.append("mov [esp%s+0x%x],eax" % (idx, d.mem.disp & 0xFFFFFFFF))
    if m == "push" and len(ins.operands) == 1 and op_is_eax(ins.operands[0]):
        tags.append("push eax")
    return tags

def esp_delta(ins):
    """Explicit stack adjustment only; call/ret effects excluded and reported separately."""
    m = ins.mnemonic
    ops = ins.operands
    if m == "push" and len(ops) == 1:
        return -ops[0].size if ops[0].type != X86_OP_REG else -4
    if m == "pop" and len(ops) == 1:
        return 4 if ops[0].type == X86_OP_REG else ops[0].size
    if m in ("sub", "add") and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ESP and ops[1].type == 3:  # X86_OP_IMM
        v = ops[1].imm
        return (-v if m == "sub" else v)
    if m == "and" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].reg == X86_REG_ESP:
        return None  # unstatic
    return 0

def fmt_ins(ins):
    return "0x%08x: %-8s %-32s | %s" % (ins.address, ins.mnemonic, ins.op_str, hx(ins.bytes))

# ---------- [2] per-site slices ----------
O("")
O("=== [2] PER-SITE 0x180-BYTE LINEAR SLICES (detail=True on hit windows only) ===")
records = []
if len(SITES) != 13:
    O("WARN: expected 13 sites, got %d -- analysis continues with actual list" % len(SITES))
for si, sv in enumerate(SITES):
    insns = disasm_window(sv, SLICE)
    O("")
    O("--- site %02d call=0x%08x  slice_insns=%d  slice_bytes=%d ---" %
      (si, sv, len(insns), sum(i.size for i in insns)))
    writes, reads, calls = [], [], []
    esp_net = 0
    esp_unstatic = False
    stop_reason = "slice_end"
    for ins in insns:
        off = ins.address - sv
        tagw = insn_eax_write(ins)
        tagr = insn_eax_read(ins)
        if tagw:
            writes.append((ins.address, off, fmt_ins(ins)))
        if tagr:
            reads.append((ins.address, off, fmt_ins(ins)))
        if ins.mnemonic == "call":
            b = ins.bytes
            if b[0] == 0xE8:
                rel = int.from_bytes(b[1:5], "little", signed=True)
                tgt = (ins.address + ins.size + rel) & 0xFFFFFFFF
                calls.append((ins.address, off, "E8->0x%08x" % tgt, fmt_ins(ins)))
            elif b[0] == 0xFF:
                calls.append((ins.address, off, "FF/indirect", fmt_ins(ins)))
            else:
                calls.append((ins.address, off, "other-call", fmt_ins(ins)))
        d = esp_delta(ins)
        if d is None:
            esp_unstatic = True
        else:
            esp_net += d
        if ins.mnemonic in ("ret", "retf", "int3"):
            stop_reason = ins.mnemonic
        O("  " + fmt_ins(ins))
    O("  [eax writes] N=%d" % len(writes))
    for a, off, s in writes:
        O("    W 0x%08x (call+0x%x) %s" % (a, off, s))
    O("  [eax reads] N=%d" % len(reads))
    for a, off, s in reads:
        O("    R 0x%08x (call+0x%x) %s" % (a, off, s))
    O("  [E8/FF calls] N=%d" % len(calls))
    for a, off, k, s in calls:
        O("    C 0x%08x (call+0x%x) %-14s %s" % (a, off, k, s))
    O("  [esp explicit net] %+d (%s); calls=%d; unstatic_adjust=%s; stop=%s" %
      (esp_net, "unstatic" if esp_unstatic else "static", len(calls), esp_unstatic, stop_reason))

    # window 0x60..0x180 consumption counts and first read
    win = [i for i in insns if WIN_LO <= (i.address - sv) < SLICE]
    cnt = {"mov ecx,eax": 0, "mov [esp+X],eax": 0, "push eax": 0}
    cands = []
    for ins in win:
        for t in classify(ins):
            if t.startswith("mov [esp"):
                cnt["mov [esp+X],eax"] += 1
            elif t in cnt:
                cnt[t] += 1
            else:
                cnt[t] = cnt.get(t, 0) + 1
            if t.startswith("mov [esp") or t in ("push eax", "mov ecx,eax"):
                cands.append((ins.address, t, ins))
    rd_win = [i for i in win if insn_eax_read(i)]
    rd_all = [i for i in insns if insn_eax_read(i)]
    first_rd = (rd_all[0].address, rd_all[0].address - sv) if rd_all else None
    first_rd_win = (rd_win[0].address, rd_win[0].address - sv) if rd_win else None
    O("  [window call+0x60..0x180] mov ecx,eax=%d  mov [esp+X],eax=%d  push eax=%d" %
      (cnt["mov ecx,eax"], cnt["mov [esp+X],eax"], cnt["push eax"]))
    O("  [first eax read in whole slice] %s" %
      ("none" if first_rd is None else "0x%08x distance=0x%x" % first_rd))
    O("  [first eax read in 0x60..0x180 window] %s" %
      ("none" if first_rd_win is None else "0x%08x distance=0x%x" % first_rd_win))
    O("  [first eax write in whole slice] %s" %
      ("none" if not writes else "0x%08x distance=0x%x" % (writes[0][0], writes[0][1])))

    # First eax redefinition relative to call+0x60 (the scrutinee window start).
    # H2 requires the returned eax to be overwritten before any window consumer.
    O("  [diag call offsets] %s" % ",".join("+0x%x" % c[1] for c in calls))
    O("  [diag eax-write offsets] %s" % ",".join("+0x%x" % w[1] for w in writes))
    w_pre = [w for w in writes if 0 < w[1] < WIN_LO]
    w_post = [w for w in writes if w[1] >= WIN_LO]
    unrelated = False
    w_desc = "none"
    if w_pre:
        w = w_pre[0]
        txt = w[2]
        # txt format: "0xADDR: mnemonic operands | bytes"; operands have
        # variable spacing, e.g. "mov      eax, 0x7e1b0c".
        body = txt.split(":", 1)[1].strip() if ":" in txt else txt
        body = body.split("|", 1)[0].strip()
        mm = re.match(r"(\S+)\s+(.*)", body)
        mnem, ops = (mm.group(1), mm.group(2)) if mm else (body, "")
        # Any write to EAX/AX/AL destroys the returned pointer; count all three.
        if (mnem == "mov" and re.match(r"eax,\s*0x", ops) or
            mnem in ("xor", "sub") and re.match(r"(?:eax,\s*eax|ax,\s*ax|al,\s*al)", ops) or
            mnem == "lea" and re.match(r"eax,\s*\[esp", ops) or
            mnem == "mov" and re.match(r"eax,\s*\[", ops) or
            mnem in ("mov", "xor") and re.match(r"(?:al|ax),", ops)):
            unrelated = True
        w_desc = "0x%08x +0x%x %s" % (w[0], w[1], txt)
    O("  [first eax write before call+0x60] %s  unrelated_to_this=%s" % (w_desc, unrelated))
    O("  [diag eax-write offsets >=0x60] %s" %
      ",".join("+0x%x:0x%x" % (w[1], w[0]) for w in w_post))

    # H3: undecidable branch merge / indirect dispatch
    jcc = [i for i in insns if i.mnemonic.startswith("j") and i.mnemonic != "jmp"]
    ind = [c for c in calls if c[2] == "FF/indirect"]
    # A jcc creates an undecidable register merge only if a forward-taken branch
    # spans at least one write to eax or ecx inside the slice.
    branch_merge = False
    for j in jcc:
        try:
            jt = int(j.op_str, 16)
        except ValueError:
            continue
        if sv < jt <= sv + SLICE:
            crossed = [i for i in insns if j.address < i.address < jt and
                       (insn_eax_write(i) or insn_ecx_write(i))]
            if crossed:
                branch_merge = True
                break
    O("  [H3 flags] jcc=%d indirect_calls=%d branch_merge=%s" %
      (len(jcc), len(ind), branch_merge))
    O("  [diag H3 jcc] %s" % ",".join("0x%x->0x%s" % (j.address, j.op_str) for j in jcc[:6]))

    records.append(dict(idx=si, call=sv, insns=insns, writes=writes, reads=reads,
                        calls=calls, esp_net=esp_net, cnt=cnt, cands=cands,
                        first_rd=first_rd, first_rd_win=first_rd_win,
                        unrelated=unrelated, w_desc=w_desc, jcc=len(jcc),
                        indirect=len(ind), branch_merge=branch_merge,
                        stop_reason=stop_reason))

# ---------- [3] candidate downstream tracing ----------
O("")
O("=== [3] CANDIDATE POINTER-SLOT TRACE (0x100 bytes -> nearest E8 -> AF10 ecx load) ===")
trace_rows = []
for r in records:
    for addr, tag, ins in r["cands"]:
        O("")
        O("--- candidate site=0x%08x cand=0x%08x tag=%s ---" % (r["call"], addr, tag))
        sub = disasm_window(addr, TRACE)
        e8s = []
        af10s = []
        ecx_loads = []
        for q in sub:
            if q.mnemonic == "call" and q.bytes[0] == 0xE8:
                rel = int.from_bytes(q.bytes[1:5], "little", signed=True)
                tgt = (q.address + q.size + rel) & 0xFFFFFFFF
                e8s.append((q.address, tgt))
                if tgt == AF10:
                    af10s.append((q.address, tgt))
            if q.mnemonic == "lea" and len(q.operands) == 2 and q.operands[0].type == X86_OP_REG and q.operands[0].reg == 92 and q.operands[1].type == X86_OP_MEM and q.operands[1].mem.base == X86_REG_ESP:
                ecx_loads.append((q.address, "lea ecx,[esp+0x%x]" % (q.operands[1].mem.disp & 0xFFFFFFFF)))
            if q.mnemonic == "mov" and len(q.operands) == 2 and q.operands[0].type == X86_OP_REG and q.operands[0].reg == 92 and q.operands[1].type == X86_OP_MEM and q.operands[1].mem.base == X86_REG_ESP:
                ecx_loads.append((q.address, "mov ecx,[esp+0x%x]" % (q.operands[1].mem.disp & 0xFFFFFFFF)))
        nearest = min(e8s, key=lambda z: z[0]) if e8s else None
        slot = None
        if tag.startswith("mov [esp"):
            slot = tag
        c_off = addr - r["call"]
        intervening = [w for w in r["writes"] if 0 < w[1] <= c_off]
        reach = "NONE (no eax redefinition between call and consumer)"
        if intervening:
            reach = "OVERWRITTEN by %s" % intervening[-1][2]
        O("  candidate_off=+0x%x eax_reachability=%s" % (c_off, reach))
        O("  slice_insns=%d nearest_E8=%s AF10_calls=%d ecx_loads=%s candidate_slot=%s" %
          (len(sub),
           "none" if nearest is None else "0x%08x->0x%08x" % nearest,
           len(af10s),
           "none" if not ecx_loads else ";".join("%s@0x%08x" % (t, a) for a, t in ecx_loads),
           slot if slot else "push-slot(esp-4, not statically equatable)"))
        verdict = "none"
        if af10s and slot:
            for a, t in ecx_loads:
                m = t[t.find("0x"):]
                if m and m in slot:
                    verdict = "YES static: %s@0x%08x precedes AF10@0x%08x" % (t, a, af10s[0][0])
                    break
        O("  AF10_this_slot_consumption: %s" % verdict)
        trace_rows.append((r["call"], addr, tag, nearest, len(af10s), verdict,
                           "overwritten" if intervening else "reachable"))

O("")
O("total candidates: %d" % len(trace_rows))
if not trace_rows:
    O("all 13 sites: zero push eax / mov [esp+X],eax in 0x60..0x180 windows -> trace set empty (none)")

# ---------- [4] conclusions ----------
O("")
O("=== [4] CONCLUSION TABLE (per site) ===")
O("site        | H1 definitional-use+AF10 | H2 eax dropped/overwritten | H3 undecidable | primary")
agg = {"H1": 0, "H2": 0, "H3": 0}
for r in records:
    # H1 requires a definition-use reaching the consumer: (a) a slot/ecx consumer
    # with static AF10 flow, and (b) no eax redefinition between call and consumer.
    h1 = False
    for z in trace_rows:
        if z[0] != r["call"] or not z[5].startswith("YES"):
            continue
        c_off = z[1] - r["call"]
        if not any(0 < w[1] <= c_off for w in r["writes"]):
            h1 = True
            break
    h2 = (r["cnt"]["mov ecx,eax"] == 0 and r["cnt"]["mov [esp+X],eax"] == 0
          and r["cnt"]["push eax"] == 0 and r["unrelated"])
    h3 = r["branch_merge"] or r["indirect"] > 0
    # Order: H1 (definitional use reaching AF10) > H2 (return overwritten before
    # window, no consuming pattern) > H3 (undecidable / insufficient evidence).
    # Sites with no pre-0x60 eax rewrite and no consuming pattern fall to H3,
    # because the returned eax may still be live beyond the observed slice.
    if h1:
        primary = "H1"
    elif h2:
        primary = "H2"
    else:
        primary = "H3"
    # make H3 flag column agree with final primary for transparency
    if primary == "H3":
        h3 = True
    agg[primary] += 1
    O("0x%08x | %-25s | %-27s | %-14s | %s" %
      (r["call"], "YES" if h1 else "NO", "YES" if h2 else "NO",
       "YES" if h3 else "NO", primary))
O("aggregate primary: H1=%d H2=%d H3=%d (total=%d)" %
  (agg["H1"], agg["H2"], agg["H3"], len(records)))
O("aggregate consumption counts (sum over 13): mov ecx,eax=%d mov [esp+X],eax=%d push eax=%d" %
  (sum(r["cnt"]["mov ecx,eax"] for r in records),
   sum(r["cnt"]["mov [esp+X],eax"] for r in records),
   sum(r["cnt"]["push eax"] for r in records)))
O("aggregate: first eax read in slice present at %d/13 sites; in 0x60..0x180 window at %d/13 sites" %
  (sum(1 for r in records if r["first_rd"]), sum(1 for r in records if r["first_rd_win"])))
O("no forced closure: unresolved indirect/branch merges are reported as H3, not guessed.")

# ---------- [5] controls ----------
O("")
O("=== [5] POSITIVE / NEGATIVE CONTROLS ===")
pos_off = va2off(0x47A9E9)
pos_call = data[pos_off:pos_off + 5]
pos_mov = data[va2off(0x47A9EE):va2off(0x47A9EE) + 2]
O("POS 0x47a9e9 call bytes: %s (expect e822040000 -> 0x%08x)" %
  (hx(pos_call), (0x47A9E9 + 5 + int.from_bytes(pos_call[1:5], "little", signed=True)) & 0xFFFFFFFF))
O("POS 0x47a9ee mov eax,esi bytes: %s (expect 8bc6) MATCH=%s" %
  (hx(pos_mov), hx(pos_mov) == "8bc6"))
for ins in md_lite.disasm(data[va2off(0x47A9E7):va2off(0x47A9E7) + 12], 0x47A9E7):
    O("    POS decode 0x%08x %s %s" % (ins.address, ins.mnemonic, ins.op_str))

neg_off = va2off(0x47A9D1)
neg_inst = next(md_lite.disasm(data[neg_off:neg_off + 16], 0x47A9D1))
O("NEG wrong anchor 0x47a9d1 first insn: %s %s | bytes=%s ; is_call=%s" %
  (neg_inst.mnemonic, neg_inst.op_str, hx(neg_inst.bytes), neg_inst.mnemonic == "call"))
O("NEG E8 call sites starting exactly at 0x47a9d1: %d (expect 0) MATCH=%s" %
  (sum(1 for v, b, o in site_a9d0 if v == 0x47A9D1),
   sum(1 for v, b, o in site_a9d0 if v == 0x47A9D1) == 0))
nop_start = 0x47A9F4
nop_off = va2off(nop_start)
nop_bytes = data[nop_off:nop_off + 12]
nop_ins = list(md.disasm(nop_bytes, nop_start))
nop_reads = [i for i in nop_ins if insn_eax_read(i)]
O("NEG nop region 0x47a9f4..0x47a9ff bytes=%s insns=%d eax_reads=%d (expect 0) MATCH=%s" %
  (hx(nop_bytes), len(nop_ins), len(nop_reads), len(nop_reads) == 0))
for i in nop_ins[:3]:
    O("    NOP decode %s" % fmt_ins(i))

O("")
O("elapsed_seconds: %.3f" % (time.time() - t0))
O("actual_rounds: PENDING_BACKFILL")
O("duration: PENDING_BACKFILL")
O("OVERTIME: PENDING_BACKFILL")

os.makedirs(OUTDIR, exist_ok=True)
hdr = ("# S426-R426-A 0x47a9d0 return-value cross-function dataflow slice\n\n"
       "- 任务: S426-R426-A (executor / hy4)\n"
       "- 生成方式: 单一 Python 脚本一次性取证并写出本文件（本脚本 %s）\n"
       "- 实际轮次: PENDING_BACKFILL\n"
       "- 耗时: PENDING_BACKFILL\n"
       "- 是否 OVERTIME: PENDING_BACKFILL\n"
       "- 约束: 仅 t628 静态取证；未启动 gamemd.exe；未做运行期推断；未猜测符号/类名。\n\n"
       "<pre>\n" % os.path.basename(__file__))
with open(EVID, "w", encoding="utf-8") as f:
    f.write(hdr)
    f.write("\n".join(LINES))
    f.write("\n</pre>\n")
print("\nWROTE %s (%d lines, %d bytes)" % (EVID, len(LINES) + 8, os.path.getsize(EVID)))
