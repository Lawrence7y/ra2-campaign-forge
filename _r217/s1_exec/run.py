#!/usr/bin/env python3
# R217 card A exec: single-pass static forensics on gamemd.exe.
# Static only. No gamemd.exe execution. Streaming disasm_lite for .text scan;
# detail=True only on the 7 short function bodies.
import sys, os, time, hashlib, struct
import capstone, pefile

T0 = time.monotonic()
BASE = "/home/t628/projects/ra2-campaign-forge"
PATH = os.path.join(BASE, "ra2bench/gamemd.exe")
OUT = os.path.join(BASE, "_r217/s1_exec")
os.makedirs(OUT, exist_ok=True)
REPORT = os.path.join(OUT, "report.txt")

data = open(PATH, "rb").read()
SHA = hashlib.sha256(data).hexdigest()
pe = pefile.PE(PATH)
IB = pe.OPTIONAL_HEADER.ImageBase
secinfo = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("latin1")
    va = IB + s.VirtualAddress
    vs = s.Misc_VirtualSize
    secinfo.append((name, va, vs, s.PointerToRawData, s.SizeOfRawData))

def rva2off(rva):
    for name, va, vs, raw, rsz in secinfo:
        hva = va - IB
        if hva <= rva < hva + max(vs, rsz):
            return raw + (rva - hva)
    return None

def va2off(va):
    return rva2off(va - IB)

def in_text(va):
    for name, v, vs, raw, rsz in secinfo:
        if name == ".text" and v <= va < v + vs:
            return True
    return False

TEXT_START, TEXT_END = 0x401000, 0x7DF38D
FUNCS = {
    "F1": 0x7cc6c3,
    "F2": 0x7cc752,
    "F3": 0x7cc7e7,
    "F4": 0x7cca34,
    "F5": 0x7ccb2e,
    "F6": 0x7ccf44,
    "F7": 0x7cca19,
}

lines = []
def emit(line=""):
    lines.append(str(line))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md.detail = True
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

# ---------------- import table ----------------
imp_by_va = {}
for entry in pe.DIRECTORY_ENTRY_IMPORT:
    dll = entry.dll.decode("latin1")
    for imp in entry.imports:
        nm = imp.name.decode("latin1") if imp.name else "ORD%d" % imp.ordinal
        imp_by_va[imp.address] = (dll, nm)

# ---------------- bounded CFG per function ----------------
# Linear sweep of up to MAX bytes from entry, bounded by func start. We follow
# direct jmp/jcc targets inside, and stop at the first ret reachable in linear
# order beyond the far branch region; for these compact functions the body is
# fully contained in the window and the linear instruction list equals CFG.
WINDOW = 0x480

def iat_name(va):
    return imp_by_va.get(va)

def analyze_func(name, entry):
    off = va2off(entry)
    code = data[off:off + WINDOW]
    insns = []
    for i in md.disasm(code, entry):
        insns.append(i)
        # Stop at first ret after at least a few instructions; bodies are small.
        if i.mnemonic.startswith("ret") and len(insns) > 4:
            # include nothing after ret for bounded body
            pass
    # Determine body end: last ret before the next function entry (or before
    # 0x60 bytes of padding). Taking the maximal reachable linear range.
    # We use: stop at first ret that is followed by another function entry or
    # by int3 padding; else continue to last ret within window.
    # Simpler robust rule for this card: body = entry .. last ret address in
    # the window that precedes the next known func entry (if any).
    next_entry = min([v for v in FUNCS.values() if v > entry], default=entry + WINDOW)
    limit = min(entry + WINDOW, next_entry)
    body = [i for i in insns if i.address < limit]
    # For F7 (0x7cca19) next entry is F4/F5; its body is just 5 pushes, call, ret.
    # For functions whose next entry is far, use first ret as natural end.
    rets = [i.address for i in body if i.mnemonic.startswith("ret")]
    if rets and not any(i.mnemonic.startswith("ret") and i.address < max(rets)
                        for i in body):
        pass
    # F4 shares region with F7/F5; its two rets are inside [0x7cca34,0x7ccb2e).
    # Choose end = max ret within the interval that starts at entry and ends
    # at next function entry.
    # F5's own body ends at its first ret 0x7ccf1c; 0x7ccf1d is a separate
    # helper (called by both F5 and F6), not part of F5's linear body.
    BODY_END = {"F5": 0x7ccf1c}
    if rets:
        end = BODY_END.get(name, max(rets))
    else:
        end = body[-1].address + body[-1].size
    # cap by next entry for F1/F2/F3/F7
    body = [i for i in body if i.address <= min(end, next_entry - 1)]
    # Recompute end precisely as last instruction end.
    last = body[-1]
    span = (last.address + last.size) - entry
    retlist = [i.address for i in body if i.mnemonic.startswith("ret")]

    # all direct call/jmp targets
    targets = set()
    target_sites = []
    for i in body:
        if i.mnemonic in ("call", "jmp") and i.operands:
            op = i.operands[0]
            if op.type == capstone.x86.X86_OP_IMM:
                t = op.imm
                targets.add(t)
                target_sites.append((i.address, i.mnemonic, t))

    # global address read/write sites: operands with absolute memory address
    # (X86_OP_MEM with base=0 index=0), excluding stack [ebp/esp].
    global_sites = []
    for i in body:
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_MEM:
                m = op.mem
                if m.base == 0 and m.index == 0 and m.disp != 0:
                    global_sites.append((i.address, i.mnemonic, i.op_str, m.disp))

    return {
        "insns": body, "span": span, "retlist": retlist,
        "targets": sorted(targets), "target_sites": target_sites,
        "global_sites": global_sites, "entry": entry, "end": last.address + last.size,
    }

results = {k: analyze_func(k, v) for k, v in FUNCS.items()}

emit("=== R217 EXEC STATIC FORENSICS ===")
emit("Script: %s" % os.path.join(OUT, "run.py"))
emit("Target: %s" % PATH)
emit("SHA256: %s" % SHA)
emit("ImageBase: 0x%x" % IB)
emit("Tool: capstone %s / pefile %s" % (capstone.__version__, pefile.__version__))
emit("")

# ---------------- 1/2/3 per function ----------------
for name in ("F1", "F2", "F3", "F4", "F5", "F6", "F7"):
    r = results[name]
    emit("--- %s @ 0x%x ---" % (name, r["entry"]))
    emit("1) instructions=%d span=0x%x (%d bytes) end=0x%x" %
         (len(r["insns"]), r["span"], r["span"], r["end"]))
    emit("   ret sites: " + (", ".join("0x%x" % x for x in r["retlist"]) or "NONE"))
    emit("2) direct call/jmp immediate targets (unique, sorted):")
    for t in r["targets"]:
        emit("   0x%x  in_text=%s" % (t, "YES" if in_text(t) else "NO"))
    emit("   call/jmp sites:")
    for a, mn, t in r["target_sites"]:
        emit("   0x%x %s 0x%x" % (a, mn, t))
    emit("3) global-address operand sites (raw capstone op_str):")
    for a, mn, ops, disp in r["global_sites"]:
        emit("   0x%x %s %s   [disp=0x%x]" % (a, mn, ops, disp))
    emit("")

# ---------------- context helper for human reading ----------------
def ctx_lines(name, site_addr):
    ins = results[name]["insns"]
    idx = next((i for i, x in enumerate(ins) if x.address == site_addr), None)
    if idx is None:
        return ["0x%x CONTEXT-NOT-IN-BODY" % site_addr]
    out = []
    for j in (idx - 1, idx, idx + 1):
        if 0 <= j < len(ins):
            x = ins[j]
            out.append("0x%x %s %s%s" % (x.address, x.mnemonic, x.op_str,
                                          "  <== SITE" if j == idx else ""))
    return out

# ---------------- 4: F1/F2/F3 ----------------
emit("=== 4) F1/F2/F3 locale time-table consumers ===")
for name in ("F1", "F2", "F3"):
    r = results[name]
    emit("--- %s ---" % name)
    # loop count: look for mov [ebp-X], imm used by dec + jne back edge
    counts = []
    for i in r["insns"]:
        if i.mnemonic == "mov" and len(i.operands) == 2 and \
           i.operands[0].type == capstone.x86.X86_OP_MEM and \
           i.operands[0].mem.base == capstone.x86.X86_REG_EBP and \
           i.operands[1].type == capstone.x86.X86_OP_IMM:
            counts.append((i.address, i.operands[0].mem.disp, i.operands[1].imm))
    emit("   stack-imm mov candidates (site, ebp-disp, imm): " +
         ", ".join("0x%x:[ebp%+d]=0x%x" % (a, d, v) for a, d, v in counts))
    # source base: [0x87c1e0] read sites
    src = [g for g in r["global_sites"] if g[3] == 0x87c1e0]
    emit("   [0x87c1e0] read sites: " + (", ".join("0x%x" % g[0] for g in src) or "NONE"))
    for g in src:
        for c in ctx_lines(name, g[0]):
            emit("     " + c)
    # source offsets: [reg + 0xNN] / [ebx + 0xNN] pushes before call 0x7d15a0
    offs = []
    for i in r["insns"]:
        if i.mnemonic == "push" and i.operands and i.operands[0].type == capstone.x86.X86_OP_MEM:
            m = i.operands[0].mem
            if m.disp > 0 and m.base in (capstone.x86.X86_REG_ESI,
                                          capstone.x86.X86_REG_EBX):
                offs.append((i.address, md.reg_name(m.base), m.disp, i.op_str))
    emit("   source push offsets (site, base, +offset): " +
         ", ".join("0x%x:%s+0x%x" % (a, base, d) for a, base, d, _ in offs))
    # separator byte: search for immediates 0x3a or movsx byte / cmp byte patterns;
    # also print all small immediates used after the two calls
    small = []
    for i in r["insns"]:
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_IMM and 0 <= op.imm <= 0xff:
                small.append((i.address, i.mnemonic, op.imm))
    emit("   byte-sized immediates seen: " +
         ", ".join("0x%x:%s:0x%x" % x for x in small))
    # allocation / free calls
    callnames = []
    for a, mn, t in r["target_sites"]:
        if mn == "call":
            nm = iat_name(t)
            callnames.append("0x%x->0x%x%s" % (a, t, (" " + nm[0] + "!" + nm[1]) if nm else ""))
    emit("   call sites: " + ", ".join(callnames))
    emit("")

# ---------------- 5: F4 ----------------
r = results["F4"]
emit("=== 5) F4 ===")
emit("   IAT resolution:")
for va in (0x7e11c8, 0x7e11cc, 0x7e11d0):
    emit("   0x%x -> %s" % (va, iat_name(va) or "NOT-IMPORT"))
emit("   stack parameter references [ebp+8..0x18]:")
for want in (8, 0xc, 0x10, 0x14, 0x18):
    hits = [i for i in r["insns"] if any(
        op.type == capstone.x86.X86_OP_MEM and
        op.mem.base == capstone.x86.X86_REG_EBP and op.mem.disp == want
        for op in i.operands)]
    emit("   [ebp+0x%x]: %s" % (want, ", ".join("0x%x %s %s" % (i.address, i.mnemonic, i.op_str) for i in hits) or "NONE"))
emit("   char-compare immediates (cmp/sub/test/add with imm <=0xff):")
for i in r["insns"]:
    if i.mnemonic in ("cmp", "sub", "test", "add", "xor", "and", "or"):
        for op in i.operands:
            if op.type == capstone.x86.X86_OP_IMM and op.imm <= 0xff:
                emit("   0x%x %s 0x%x  (%s)" % (i.address, i.mnemonic, op.imm, i.op_str))
emit("   ret sites: " + ", ".join("0x%x" % a for a in r["retlist"]))
emit("")

# ---------------- 6: F5 switch ----------------
r = results["F5"]
emit("=== 6) F5 switch character dispatch ===")
# GCC-style compare tree: cmp eax, K ; jg HIGH ; je K_BRANCH ; <sub/dec chain>.
# Each sub/dec chain has its own base from its guarding cmp. Model per-chain.
branches = []
branch_chain = []
chain_base = None
pending_cmp = []
jg_targets = set()
for i in r["insns"]:
    # A jg/jle branch target restarts the compare tree with the original eax.
    if i.address in jg_targets:
        chain_base = 0
        pending_cmp = []
    if i.mnemonic in ("jg", "jle") and i.operands and \
       i.operands[0].type == capstone.x86.X86_OP_IMM:
        jg_targets.add(i.operands[0].imm)
    if i.mnemonic == "movsx" and len(i.operands) == 2 and \
       i.operands[1].type == capstone.x86.X86_OP_MEM and \
       i.operands[1].mem.base == capstone.x86.X86_REG_EBP:
        chain_base = None
        pending_cmp = []
    if i.mnemonic == "cmp" and len(i.operands) == 2 and \
       i.operands[0].type == capstone.x86.X86_OP_REG and \
       i.operands[0].reg == capstone.x86.X86_REG_EAX and \
       i.operands[1].type == capstone.x86.X86_OP_IMM:
        pending_cmp.append(i.operands[1].imm)
        chain_base = 0  # eax at chain entry is the original input char
        branch_chain.append((i.address, "cmp-base", i.operands[1].imm, i.operands[1].imm))
    if i.mnemonic == "sub" and len(i.operands) == 2 and \
       i.operands[0].type == capstone.x86.X86_OP_REG and \
       i.operands[0].reg == capstone.x86.X86_REG_EAX and \
       i.operands[1].type == capstone.x86.X86_OP_IMM and chain_base is not None:
        pending_cmp = []  # a subtract chain start: later je's use chain_base
        chain_base += i.operands[1].imm
        branch_chain.append((i.address, "sub", i.operands[1].imm, chain_base))
    elif i.mnemonic == "dec" and len(i.operands) == 1 and \
         i.operands[0].type == capstone.x86.X86_OP_REG and \
         i.operands[0].reg == capstone.x86.X86_REG_EAX and chain_base is not None:
        chain_base += 1
        branch_chain.append((i.address, "dec", 1, chain_base))
    if i.mnemonic == "je" and i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM:
        if pending_cmp:
            ch = pending_cmp[-1]
        elif chain_base is not None:
            ch = chain_base
        else:
            ch = None
        if ch is not None and i.address <= 0x7ccf1c:
            branches.append((i.address, ch, i.operands[0].imm))
emit("   subtract/dec chain with per-region base (site, op, imm, resolved char code):")
for a, op, imm, cum in branch_chain:
    emit("   0x%x %s 0x%x -> char=0x%x (%s)" % (a, op, imm, cum,
         chr(cum) if 32 <= cum < 127 else "nonprint"))
emit("   je dispatch (site, char code, target):")
for a, ch, t in branches:
    emit("   0x%x char=0x%x (%s) -> 0x%x" %
         (a, ch, chr(ch) if 32 <= ch < 127 else "nonprint", t))
# For each unique branch target, find first call in its immediate vicinity
emit("   branch-target next-level calls (linear from branch target, up to 0x60 bytes):")
for _, ch, t in branches:
    off = va2off(t)
    calls = []
    if off is not None:
        for i in md.disasm(data[off:off+0x60], t):
            if i.mnemonic == "call":
                if i.operands and i.operands[0].type == capstone.x86.X86_OP_IMM:
                    calls.append(i.operands[0].imm)
                else:
                    calls.append("indirect:" + i.op_str)
    emit("   char 0x%x @0x%x -> calls %s" % (ch, t, ", ".join("0x%x" % x if isinstance(x,int) else x for x in calls[:4]) or "NONE"))
emit("")

# ---------------- 7: F7 ----------------
r = results["F7"]
emit("=== 7) F7 passes args to F4 ===")
for i in r["insns"]:
    emit("   0x%x %s %s" % (i.address, i.mnemonic, i.op_str))
emit("")

# ---------------- xref sweep: whole .text, streaming disasm_lite ----------------
emit("=== XREF SWEEP (.text disasm_lite, 64KB chunks) ===")
xref_hits = {v: [] for v in FUNCS.values()}
caller_cnt = {}
text_off = va2off(TEXT_START)
total_insns = 0
CH = 64 * 1024
pos = TEXT_START
end_va = TEXT_END
while pos < end_va:
    chunk_va = pos
    chunk_off = va2off(chunk_va)
    remaining = min(CH, end_va - chunk_va)
    blob = data[chunk_off:chunk_off + remaining]
    for (addr, sz, mnemonic, op_str) in md_lite.disasm_lite(blob, chunk_va):
        total_insns += 1
        if mnemonic in ("call", "jmp"):
            # immediate target is the last hex token after '0x'
            if op_str.startswith("0x") and " " not in op_str:
                try:
                    t = int(op_str, 16)
                except ValueError:
                    continue
                if t in xref_hits:
                    xref_hits[t].append(addr)
                    caller_cnt[t] = caller_cnt.get(t, 0) + 1
    pos += remaining
emit("total .text instructions scanned: %d" % total_insns)
# Byte-level E8/E9 rel32 verification across the whole .text raw range. This
# is alignment-independent and catches call sites that linear disasm_lite may
# miss when it desynchronizes on embedded data.
byte_xrefs = {v: [] for v in FUNCS.values()}
t_off = va2off(TEXT_START)
t_len = TEXT_END - TEXT_START
tbuf = data[t_off:t_off + t_len]
for k in range(len(tbuf) - 4):
    op = tbuf[k]
    if op == 0xE8 or op == 0xE9:
        rel = struct.unpack_from("<i", tbuf, k + 1)[0]
        site = TEXT_START + k
        target = site + 5 + rel
        if target in byte_xrefs:
            byte_xrefs[target].append(site)
for name, va in sorted(FUNCS.items(), key=lambda kv: kv[1]):
    lin = sorted(xref_hits[va])
    by = sorted(byte_xrefs[va])
    emit("%s 0x%x e8/e9 callers: linear=%d byte-level=%d" % (name, va, len(lin), len(by)))
    emit("   linear:   " + ", ".join("0x%x" % x for x in lin))
    emit("   bytablevel: " + ", ".join("0x%x" % x for x in by))
emit("")

# dword scan across all raw sections for the 7 entry addresses
emit("=== DWORD IMMEDIATE DATA SCAN (all sections, 4-byte LE) ===")
for name, va in sorted(FUNCS.items(), key=lambda kv: kv[1]):
    pat = struct.pack("<I", va)
    hits = []
    for sname, sva, vs, raw, rsz in secinfo:
        blob = data[raw:raw + rsz]
        start = 0
        while True:
            k = blob.find(pat, start)
            if k < 0:
                break
            # report section VA corresponding to file raw offset
            hits.append((sname, sva + k, raw + k))
            start = k + 1
    emit("%s 0x%x data dword refs = %d" % (name, va, len(hits)))
    emit("   " + ", ".join("%s:0x%x(raw:0x%x)" % h for h in hits[:60]))
emit("")

# ---------------- counterchecks ----------------
emit("=== COUNTERCHECKS ===")
PASS = 0
FAIL = 0
def cc(tag, ok, claim, actual):
    global PASS, FAIL
    if ok:
        PASS += 1
        emit("PASS %s: %s (actual: %s)" % (tag, claim, actual))
    else:
        FAIL += 1
        emit("FAIL %s: card says %s; ACTUAL: %s" % (tag, claim, actual))

# N1 separator 0x3a: enumerate 0x3a immediates in F1 body
f1 = results["F1"]
sep_sites = [(i.address, i.mnemonic, i.op_str) for i in f1["insns"]
             if any(op.type == capstone.x86.X86_OP_IMM and op.imm == 0x3a for op in i.operands)]
cc("N1", bool(sep_sites), "F1 separator byte 0x3a",
   ", ".join("0x%x %s %s" % x for x in sep_sites) if sep_sites else "no 0x3a immediate in F1")

# N2 loop counts
f1cnt = [(a, d, v) for a, d, v in [
    (i.address, i.operands[0].mem.disp, i.operands[1].imm)
    for i in f1["insns"] if i.mnemonic == "mov" and len(i.operands) == 2 and
    i.operands[0].type == capstone.x86.X86_OP_MEM and
    i.operands[0].mem.base == capstone.x86.X86_REG_EBP and
    i.operands[1].type == capstone.x86.X86_OP_IMM]]
f2 = results["F2"]
f2cnt = [(i.address, i.operands[0].mem.disp, i.operands[1].imm)
         for i in f2["insns"] if i.mnemonic == "mov" and len(i.operands) == 2 and
         i.operands[0].type == capstone.x86.X86_OP_MEM and
         i.operands[0].mem.base == capstone.x86.X86_REG_EBP and
         i.operands[1].type == capstone.x86.X86_OP_IMM]
cc("N2", (7 in [v for _, _, v in f1cnt]) and (0xc in [v for _, _, v in f2cnt]),
   "F1 loop=7 / F2 loop=12",
   "F1 stack-imms=%s F2 stack-imms=%s" % (f1cnt, f2cnt))

# N3 F3 alloc size 0xac
f3 = results["F3"]
ac_sites = [(i.address, i.mnemonic, i.op_str) for i in f3["insns"]
            if any(op.type == capstone.x86.X86_OP_IMM and op.imm == 0xac for op in i.operands)]
cc("N3", bool(ac_sites), "F3 allocation size 0xac",
   ", ".join("0x%x %s %s" % x for x in ac_sites) if ac_sites else "no 0xac immediate in F3 body")

# N4 F4 two rets incl 0x7ccb2d
cc("N4", (0x7ccb2d in results["F4"]["retlist"]) and len(results["F4"]["retlist"]) >= 2,
   "F4 has 2 rets incl 0x7ccb2d",
   "rets=%s" % ", ".join("0x%x" % x for x in results["F4"]["retlist"]))

# N5 F5 has 0x25 handling branch
f5_chars = [ch for _, ch, _ in branches]
cc("N5", 0x25 in f5_chars, "F5 handles 0x25 (%%)",
   "char codes=%s" % ", ".join("0x%x" % x for x in f5_chars))

# N6 F7 five args to F4, fifth = 0
f7 = results["F7"]
pushes = [(i.address, i.op_str) for i in f7["insns"] if i.mnemonic == "push"]
cc("N6", len(pushes) == 5 and pushes[0][1].strip() == "0",
   "F7 pushes 5 args, fifth(=first push)=0",
   "pushes=%s" % ", ".join("0x%x:%s" % (a, o) for a, o in pushes))

emit("")
emit("PASS=%d FAIL=%d" % (PASS, FAIL))
emit("Elapsed: %.3fs" % (time.monotonic() - T0))
emit("Total .text instructions: %d" % total_insns)

text = "\n".join(lines) + "\n"
open(REPORT, "w").write(text)
sys.stdout.write(text)
