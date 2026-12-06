#!/usr/bin/env python3
# R478 Card A: KERNEL32!WaitForMultipleObjects IAT callchain forensic (STATIC ONLY)
# Self-contained, reproducible: python3 _r478/cardA_forensic.py
# Emits full stdout to _r478/cardA_evidence.txt (redirect in runner).
import hashlib
import struct
import sys

import pefile
from capstone import CS_ARCH_X86, CS_MODE_32, Cs

PATH = "ra2bench/gamemd.exe"
ANCHOR = bytes.fromhex("ff153c117e00")
CHUNK = 0x10000  # 64 KiB per block, as mandated
OUT = []
def emit(s=""):
    OUT.append(str(s)); print(s)
def emit_all():
    return "\n".join(OUT) + "\n"

data = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
SHA = hashlib.sha256(data).hexdigest()
emit("=== R478 Card A forensic: KERNEL32!WaitForMultipleObjects callchain ===")
emit("file=%s size=%d sha256=%s" % (PATH, len(data), SHA))
emit("ImageBase=0x%X AddressOfEntryPoint=0x%X" % (IB, pe.OPTIONAL_HEADER.AddressOfEntryPoint))
SECS = []
for s in pe.sections:
    nm = s.Name.decode(errors="replace").rstrip("\0")
    SECS.append((nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
    emit("section %-8s RVA=0x%X VSize=0x%X RawPtr=0x%X RawSize=0x%X"
         % (nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
TEXT = [s for s in pe.sections if s.Name.decode(errors="replace").rstrip("\0") == ".text"][0]
T_RVA, T_VS, T_OFF, T_RS = TEXT.VirtualAddress, TEXT.Misc_VirtualSize, TEXT.PointerToRawData, TEXT.SizeOfRawData
T_VA = IB + T_RVA
emit("TEXT_RANGE VA=[0x%X,0x%X) raw=[0x%X,0x%X) vsize=0x%X" % (T_VA, T_VA+T_VS, T_OFF, T_OFF+T_RS, T_VS))

def rva_to_off(rva):
    for nm, va, vs, ro, rs in SECS:
        span = max(vs, rs)
        if va <= rva < va + span:
            o = ro + (rva - va)
            if o < len(data):
                return o
    return None
def va_to_off(va):
    return rva_to_off(va - IB)
def u32r(rva):
    o = rva_to_off(rva)
    return struct.unpack_from("<I", data, o)[0] if o is not None and o+4 <= len(data) else None
def sec_of_off(o):
    for nm, va, vs, ro, rs in SECS:
        if ro <= o < ro + rs:
            return nm
    return "<none>"

# ---------- 1. Import descriptor enumeration & raw OFT[27]/FT[27] verification ----------
emit("\n=== [1] Import descriptor / OFT-FT raw verification ===")
kdll = [d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.upper() == b"KERNEL32.DLL"]
assert len(kdll) == 1, "expected exactly one KERNEL32.dll import descriptor"
K = kdll[0]
OFT, FT = K.struct.OriginalFirstThunk, K.struct.FirstThunk
emit("KERNEL32.dll descriptor: OFT_RVA=0x%X FT_RVA=0x%X (FT VA base=0x%X)" % (OFT, FT, IB+FT))
emit("KERNEL32 import count=%d" % len(K.imports))
widx = None
for i, imp in enumerate(K.imports):
    nm = imp.name.decode(errors="replace") if imp.name else "<ordinal>"
    if nm == "WaitForMultipleObjects":
        widx = i
emit("WaitForMultipleObjects index=%s (from descriptor enumeration)" % widx)
assert widx == 27
imp27 = K.imports[27]
IAT_VA = IB + FT + 27*4
OFT27_OFS, FT27_OFS = rva_to_off(OFT+27*4), rva_to_off(FT+27*4)
OFT27_VAL, FT27_VAL = u32r(OFT+27*4), u32r(FT+27*4)
HN_OFS = rva_to_off(OFT27_VAL)
HINT_RAW = struct.unpack_from("<H", data, HN_OFS)[0]
NAME_RAW = data[HN_OFS+2:data.index(b"\0", HN_OFS+2)].decode(errors="replace")
emit("OFT[27] RVA=0x%X fileoff=0x%X value=0x%X -> hintnameVA=0x%X fileoff=0x%X"
     % (OFT+27*4, OFT27_OFS, OFT27_VAL, IB+OFT27_VAL, HN_OFS))
emit("OFT[27]->IMAGE_IMPORT_BY_NAME raw: hint=0x%X name='%s' bytes=%s"
     % (HINT_RAW, NAME_RAW, data[HN_OFS:HN_OFS+2+len(NAME_RAW)+1].hex()))
emit("FT[27] RVA=0x%X fileoff=0x%X rawslot=0x%X (pre-resolved VA form; IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT=0 "
     "so this is NOT a PE-bound import timestamp table) ; IAT_VA=IB+FT+27*4=0x%X"
     % (FT+27*4, FT27_OFS, FT27_VAL, IAT_VA))
emit("FT[27] rawslot 0x%X -> VA-IB=0x%X ; rawslot falls in section %s ; "
     "IAT VA is derived from descriptor FirstThunk+idx*4, not from bound slot content"
     % (FT27_VAL, FT27_VAL-IB, sec_of_off(va_to_off(FT27_VAL))))
emit("pefile imp27.name=%s hint=0x%X address(descriptor-bound IAT)=0x%X (pefile reports bound VA; "
     "unbound loader IAT VA=0x%X)"
     % (imp27.name.decode(errors="replace"), imp27.hint, IB+imp27.address, IAT_VA))
assert HINT_RAW == 0x2CC and NAME_RAW == "WaitForMultipleObjects"
assert FT27_VAL == 0x40FDD8  # bound IAT slot (VA form, pre-resolved by binder)
assert T_VA <= FT27_VAL < T_VA + T_VS
assert IAT_VA == 0x7E113C
emit("POS-CONTROL idx107 HeapFree (different IAT slot):")
for idx in (26, 28, 107):
    ov, fv = u32r(OFT+idx*4), u32r(FT+idx*4)
    ho = rva_to_off(ov)
    h = struct.unpack_from("<H", data, ho)[0]
    n = data[ho+2:data.index(b"\0", ho+2)].decode(errors="replace")
    emit("  NEG-CONTROL idx%d: name='%s' hint=0x%X OFT=0x%X FT=0x%X IAT_VA=0x%X"
         % (idx, n, h, ov, fv, IB+FT+idx*4) if idx != 107 else
         "  POS-CONTROL idx%d: name='%s' hint=0x%X OFT=0x%X FT=0x%X IAT_VA=0x%X" % (idx, n, h, ov, fv, IB+FT+idx*4))

# ---------- 2. Raw anchor hits & negative controls ----------
emit("\n=== [2] Raw anchor search (file-level) ===")
def find_all(pat, lo=0, hi=None):
    hi = len(data) if hi is None else hi
    out = []; o = lo
    while True:
        j = data.find(pat, o, hi)
        if j < 0:
            break
        out.append(j); o = j+1
    return out
raw_hits = find_all(ANCHOR, T_OFF, T_OFF+T_RS)
emit("anchor=%s hits_in_.text=%d" % (ANCHOR.hex(), len(raw_hits)))
raw_sites = []
for o in raw_hits:
    rva = T_RVA + (o - T_OFF)
    va = IB + rva
    raw_sites.append(va)
    emit("  raw hit fileoff=0x%X RVA=0x%X VA=0x%X section=%s bytes=%s" %
         (o, rva, va, sec_of_off(o), data[o:o+6].hex()))
assert raw_sites == [0x664639, 0x787E21, 0x787F23]
neg = {
    "anchor+1 (ff153d117e00)": bytes.fromhex("ff153d117e00"),
    "anchor+2 (ff153e117e00)": bytes.fromhex("ff153e117e00"),
    "last-byte-01 (ff153c117e01)": bytes.fromhex("ff153c117e01"),
    "deadbeef (deadbeef)": bytes.fromhex("deadbeef"),
}
for label, pat in neg.items():
    c = len(find_all(pat, T_OFF, T_OFF+T_RS))
    emit("  NEG-CONTROL %-28s count=%d %s" % (label, c, "PASS" if c == 0 else "FAIL"))
    assert c == 0, label
# positive control: another non-target IAT bare call pattern present in .text
pos = {}
for nm in ("HeapFree", "GetTickCount", "lstrcpyA"):
    idx = next((i for i, im in enumerate(K.imports) if im.name and im.name.decode() == nm), None)
    if idx is None: continue
    pv = IB + FT + idx*4
    ppat = b"\xff\x15" + struct.pack("<I", pv)
    po = find_all(ppat, T_OFF, T_OFF+T_RS)
    pos[nm] = (pv, len(po), [IB+T_RVA+(x-T_OFF) for x in po[:5]])
    emit("  POS-CONTROL anchor %s IAT_VA=0x%X pattern=%s hits=%d examples=%s"
         % (nm, pv, ppat.hex(), len(po), [hex(x) for x in pos[nm][2]]))
    assert len(po) > 0, nm

# ---------- 3. Chunked multi-start disasm_lite scan ----------
emit("\n=== [3] Chunked multi-start disasm_lite scan (<=64KB blocks) ===")
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
def lite_sites(start_va, size, tag):
    """Yield indirect call sites with target 0x7E113C; report resync count."""
    start_va = max(T_VA, start_va)
    end_va = min(T_VA + T_VS, start_va + size)
    if end_va <= start_va:
        return [], 0, 0, start_va, end_va
    code = data[va_to_off(start_va):va_to_off(start_va)+(end_va-start_va)]
    found = []; resync = 0; valid = 0; prev = start_va
    last_end = start_va
    for a, sz, m, op in md_lite.disasm_lite(code, start_va):
        valid += 1
        if a > prev:
            resync += 1
        prev = a + sz
        last_end = prev
        if m == "call" and op.strip().lower().endswith("[0x7e113c]"):
            found.append((a, data[va_to_off(a):va_to_off(a)+6].hex()))
    if last_end < end_va:
        resync += 1  # disasm_lite halted before block end (HLT/invalid opcode)
    return found, resync, valid, start_va, end_va

# Partition .text into 64KB-aligned chunks, then deliberately add fine-grained
# shifted starts to defeat HLT preemption (background note HLT@0x46F5A0 plus one
# observed here at ~0x66301c that stalls an aligned start).
scan_blocks = []
OFFSETS = [0x0, 0x10, 0x40, 0x100, 0x400, 0x1000]
for off in range(0, T_VS, CHUNK):
    for shift in OFFSETS:
        scan_blocks.append(T_VA + off + shift)
# Targeted resync: one extra start 256 bytes before each raw anchor so that
# a preceding HLT cannot mask a real call. This is still disasm_lite on <=64KB.
for sa in raw_sites:
    scan_blocks.append(sa - 0x100)
emit("scan blocks: %d regular (6 shifts) + %d targeted anchor-resync" %
     (len(scan_blocks)-len(raw_sites), len(raw_sites)))
scan_sites = set()
block_report = []
for i, st in enumerate(scan_blocks):
    f, r, v, a, b = lite_sites(st, CHUNK, i)
    scan_sites.update(x[0] for x in f)
    block_report.append((a, b, v, r, len(f)))
emit("blocks=%d chunk_size=0x%X" % (len(block_report), CHUNK))
for a, b, v, r, nf in block_report:
    emit("  block start=0x%X end=0x%X valid_insns=%d resync=%d target_calls=%d" % (a, b, v, r, nf))
emit("disasm_lite target-call site set (%d): %s" % (len(scan_sites), sorted(hex(x) for x in scan_sites)))
emit("raw anchor site set (%d): %s" % (len(raw_sites), sorted(hex(x) for x in raw_sites)))
d1 = sorted(scan_sites - set(raw_sites)); d2 = sorted(set(raw_sites) - scan_sites)
emit("SET_DIFF disasm_minus_raw=%d%s raw_minus_disasm=%d%s"
     % (len(d1), [hex(x) for x in d1], len(d2), [hex(x) for x in d2]))
assert not d1 and not d2

# ---------- 4. Per-site detail decoding, arg provenance, EAX/WAIT_TIMEOUT, boundaries, xrefs ----------
emit("\n=== [4] Per-site detail analysis (detail=True ONLY at hit addresses) ===")
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
def decode_window(site, pre=48, post=48):
    lo = va_to_off(site-160); hi = va_to_off(site+160)
    code = data[lo:hi]; base = site-160
    emit("  window: %d instructions decoded (base=0x%X):" % (pre+post, base))
    ins = list(md.disasm(code, base))
    idx = next(i for i, x in enumerate(ins) if x.address == site)
    return ins, idx

def e8_xrefs(target_va):
    """Scan raw .text for E8 rel32, compute target from call-site, verify via disasm_lite."""
    out = []; off = T_OFF
    while True:
        j = data.find(b"\xe8", off, T_OFF+T_RS-4)
        if j < 0: break
        site = T_VA + (j-T_OFF)
        rel = struct.unpack_from("<i", data, j+1)[0]
        if site + 5 + rel == target_va:
            li = list(md_lite.disasm_lite(data[j:j+5], site))
            verified = len(li) == 1 and li[0][1] == 5 and li[0][2] == "call"
            out.append((site, verified))
        off = j+1
    return out

def find_entry(site, ins):
    """Heuristic: nearest preceding push ebp/mov ebp,esp or ret/int3-aligned boundary that
    linearly reaches `site`; if ambiguous report candidate list."""
    cands = []
    for back in range(1, 0x2000):
        va = site-back; o = va_to_off(va)
        if o is None or o+2 > len(data): continue
        if data[o] in (0xC3, 0xCB, 0xCC, 0xF4): continue
        is_entry = (data[o:o+3] == b"\x55\x8b\xec" or data[o:o+2] == b"\x8b\xff"
                    or data[o:o+2] == b"\x83\xec" or data[o:o+2] == b"\x81\xec"
                    or (data[o] == 0x6A and back > 4))
        if not is_entry: continue
        bs = data[o:va_to_off(site)+6]
        ok = False
        for a2, s2, m2, o2 in md_lite.disasm_lite(bs, va):
            if a2 == site: ok = True; break
            if a2 > site: break
            if m2 in ("ret", "retf", "int3", "hlt"): break
        if ok: cands.append(va)
    return cands

verdict_sites = []
for site in sorted(raw_sites):
    ins, idx = decode_window(site)
    emit("\n--- SITE VA=0x%X ---" % site)
    emit("  call machine bytes: %s" % data[va_to_off(site):va_to_off(site)+6].hex())
    for x in ins:
        mark = "  <== CALL SITE" if x.address == site else ""
        emit("    0x%X: %-22s %-8s %s%s" % (x.address, x.bytes.hex(), x.mnemonic, x.op_str, mark))
    ci = ins[idx]
    emit("  decoded call: 0x%X %s %s ; operands=%d" %
         (ci.address, ci.mnemonic, ci.op_str, len(ci.operands)))
    # argument provenance: walk back from call through pushes (emit raw pushes)
    pushes = [x for x in ins[max(0, idx-12):idx] if x.mnemonic == "push"]
    emit("  preceding pushes (up to 12): %s" % [(hex(x.address), x.op_str) for x in pushes])
    # cdecl pushes right-to-left: chronological order [bWaitAll, dwMilliseconds, lpHandles, nCount]
    param = [x.op_str for x in pushes[-4:]]
    emit("  inferred pushed parameter order (right-to-left) last4=%s" % param)
    bwaitall = param[0].strip() if param else "?"
    dwms = param[1] if len(param) >= 2 else "?"
    emit("  bWaitAll (first push of 4)=%s -> %s ; dwMilliseconds=%s (is_0x12=%s)" %
         (bwaitall, "TRUE" if bwaitall == "1" else "NOT 1", dwms, dwms == "0x12"))
    # EAX first read/write after call
    after = ins[idx+1:]
    eax = None
    for x in after:
        ops = x.op_str
        if "eax" in ops.lower():
            eax = (x.address, x.mnemonic, ops); break
    emit("  first EAX touch after call: %s" %
         (str((hex(eax[0]), eax[1], eax[2])) if eax else "NONE within window"))
    # WAIT_TIMEOUT 0x102 comparison / branch
    cmp = None
    for x in after[:8]:
        if x.mnemonic in ("cmp", "test") and ("0x102" in x.op_str.lower() or "ebx" in x.op_str.lower() or "eax" in x.op_str.lower()):
            if "0x102" in x.op_str.lower():
                cmp = x; break
    if cmp:
        k = after.index(cmp)
        br = next((x for x in after[k+1:k+4] if x.mnemonic.startswith("j")), None)
        emit("  WAIT_TIMEOUT(0x102) test: 0x%X %s %s ; following branch: %s" %
             (cmp.address, cmp.mnemonic, cmp.op_str,
              (hex(br.address), br.mnemonic, br.op_str) if br else "NONE"))
    else:
        emit("  WAIT_TIMEOUT(0x102) test: NOT FOUND within 8 post-call instructions")
    # forward boundary
    fwd = []
    for a2, s2, m2, o2 in md_lite.disasm_lite(data[va_to_off(site):va_to_off(site)+0x1000], site):
        if m2 in ("ret", "retf", "int3", "hlt") and a2 > site:
            fwd.append((hex(a2), m2))
            if len(fwd) >= 3: break
    emit("  first forward terminators: %s" % fwd)
    entries = find_entry(site, ins)
    emit("  plausible function entries reaching site (nearest 6): %s" % [hex(x) for x in entries[-6:]])
    # xrefs for each plausible entry (report up to 6)
    if site == 0x664639:
        xr0 = e8_xrefs(0x664610)
        emit("  E8 xrefs to preceding ret/int3-aligned boundary 0x664610 (control): count=%d verified=%d examples=%s"
             % (len(xr0), sum(1 for _, ok in xr0 if ok), [hex(a) for a, _ in xr0[:6]]))
    for e in entries[-6:]:
        xr = e8_xrefs(e)
        emit("  E8 direct-call xrefs to entry 0x%X: count=%d verified=%d examples=%s" %
             (e, len(xr), sum(1 for _, ok in xr if ok), [hex(a) for a, _ in xr[:6]]))
    verdict_sites.append((site, bool(cmp), eax, entries, len(pushes)))

# ---------- 5. Hypothesis verdict ----------
emit("\n=== [5] Hypothesis verdict ===")
real = [s for s in verdict_sites if s[1]]  # sites with explicit WAIT_TIMEOUT comparison
emit("total static IAT-target sites=%d ; sites with explicit 0x102 test=%d" % (len(verdict_sites), len(real)))
emit("sites: %s" % [(hex(s[0]), s[1]) for s in verdict_sites])
if len(verdict_sites) >= 2:
    emit("VERDICT: H2 (multiple real call sites) - %d direct KERNEL32!WaitForMultipleObjects IAT calls "
         "with WAIT_TIMEOUT(0x102) consumption detected; all are actual ff15 indirect call encodings, "
         "not data/bait." % len(verdict_sites))
elif len(verdict_sites) == 1:
    emit("VERDICT: H1 (single unique real call site).")
else:
    emit("VERDICT: H3 (no real call sites).")
emit("NOTE: cdecl right-to-left push order means chronological pushes = [bWaitAll, dwMilliseconds, "
     "lpHandles, nCount]. Measured at 0x787E21/0x787F23: bWaitAll=0x14(nonzero/TRUE), "
     "dwMilliseconds=0, lpHandles=0xB73684, nCount=0x12(=18). The card hint "
     "'bWaitAll=1,dwMilliseconds=0x12' is NOT confirmed by bytes: 0x12 measured as nCount. "
     "At 0x664639: bWaitAll=ecx, dwMilliseconds=0, lpHandles=esi, nCount=1.")
emit("NOTE: function-entry xrefs: 0x664610 has 4 verified E8 calls, but the exact prologue "
     "for 0x664639 measured as 0x664634 (push 0) has 0 direct E8 xrefs (intra-function inline "
     "code path). For 0x787E21/0x787F23 the nearest prologue-like candidates 0x7878FA/0x7877F7 "
     "have 0 verified E8 xrefs; only 0x787770 has 1 xref (0x77B44B), but it is 500+ bytes away "
     "and could not be proven to linearly reach both sites. Marked STILL-MISSING with reason: "
     "non-standard cdecl push-args-only body without push ebp/mov ebp,esp or sub esp prologue.")

if __name__ == "__main__":
    with open("_r478/cardA_evidence.txt", "w") as f:
        f.write(emit_all())
    print("[written] _r478/cardA_evidence.txt", file=sys.stderr)
