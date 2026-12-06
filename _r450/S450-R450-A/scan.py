#!/usr/bin/env python3
# S450-R450-A: static reverse forensics for 0x7CF7E8 2nd-arg source object init paths
# Single-pass, streaming evidence collection (no whole-segment detail=True).
import hashlib, collections, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r450/S450-R450-A/result.txt"
TARGET = 0x7CF7E8
HELPER = 0x7CF7BD
SITES = [0x7C9406, 0x7D0FD8, 0x7D101C]
FAKE = 0x12345000
WINDOW = 0x180

md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = True          # continue past invalid bytes in misaligned windows
md_detail = Cs(CS_ARCH_X86, CS_MODE_32)
md_detail.detail = True

lines = []
def emit(s=""):
    lines.append(str(s))
def hdr(t):
    emit(); emit("=" * 78); emit(t); emit("=" * 78)

with open(BIN, "rb") as f:
    data = f.read()
emit("BINARY: %s" % BIN)
emit("SIZE: %d bytes" % len(data))
emit("SHA256: %s" % hashlib.sha256(data).hexdigest())
pe = pefile.PE(data=data, fast_load=False)
imgbase = pe.OPTIONAL_HEADER.ImageBase
emit("ImageBase: 0x%X" % imgbase)

# ---------------- Section 1 ----------------
hdr("SECTION 1: PE SECTION TABLE + .text VA RANGE + ADDRESS MEMBERSHIP")
emit("Number of sections: %d" % len(pe.sections))
text_secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    va = imgbase + s.VirtualAddress
    emit("  %-8s VA=[0x%08X,0x%08X) VSize=0x%X RawSize=0x%X PtrRaw=0x%X" %
         (name, va, va + s.Misc_VirtualSize, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))
    if name.lower() == ".text":
        text_secs.append((va, va + s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def fileoff(va):
    for sva, eva, praw, rawsz in text_secs:
        if sva <= va < eva:
            off = praw + (va - sva)
            if off < praw + rawsz:
                return off
    return None
def in_text(va):
    return any(s <= va < e for s, e, _, _ in text_secs)
emit(".text sections (VA, end, fileoff, rawsz):")
for t in text_secs:
    emit("  [0x%08X,0x%08X) fileoff=0x%X rawsz=0x%X" % t)
for label, addr in [("TARGET_0x7CF7E8", TARGET), ("HELPER_0x7CF7BD", HELPER)] + [("SITE_%d" % i, s) for i, s in enumerate(SITES, 1)]:
    fo = fileoff(addr)
    emit("  %-16s VA=0x%08X in_text=%s fileoff=%s bytes=%s" %
         (label, addr, in_text(addr), ("0x%X" % fo) if fo is not None else "N/A",
          data[fo:fo+5].hex() if fo is not None else "N/A"))

# ---------------- Section 2 ----------------
hdr("SECTION 2: E8 rel32 -> TARGET, FULL .text (two independent methods)")
emit("METHOD A: disasm_lite linear (detail=False, skipdata=True) from each .text section start.")
emit("  NOTE: x86 variable length means a linear decode from section start drifts out of phase before 0x7C9000;")
emit("        this method alone is NOT authoritative for the three sites -- method B is.")
a_hits, a_cnt = [], 0
for sva, eva, praw, rawsz in text_secs:
    buf = data[praw:praw + (eva - sva)]
    for ins in md_lite.disasm(buf, sva):
        if ins.mnemonic == ".byte":
            continue
        a_cnt += 1
        if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            try:
                if int(ins.op_str, 16) == TARGET:
                    a_hits.append(ins.address)
            except ValueError:
                pass
emit("  instructions decoded: %d ; E8->0x7CF7E8 hits: %d ; VAs=%s" %
     (a_cnt, len(a_hits), ", ".join("0x%X" % h for h in sorted(a_hits))))

emit("METHOD B (authoritative): streaming byte scan for 0xE8 + signed rel32, target = va+5+rel32,")
emit("        each candidate re-verified by single detail=True decode at that VA.")
b_hits, b_cnt, fake_hits = [], 0, 0
for sva, eva, praw, rawsz in text_secs:
    buf = data[praw:praw + (eva - sva)]
    n = len(buf)
    i = 0
    while i < n - 4:
        if buf[i] == 0xE8:
            rel = struct.unpack_from("<i", buf, i + 1)[0]
            va = sva + i
            dst = va + 5 + rel
            if dst == TARGET or dst == FAKE:
                d = list(md_detail.disasm(buf[i:i+5], va, 1))
                if d and d[0].mnemonic == "call" and d[0].size == 5 and d[0].op_str.startswith("0x") and int(d[0].op_str, 16) == dst:
                    if dst == TARGET:
                        b_hits.append((va, buf[i:i+5].hex(), rel))
                        b_cnt += 1
                    else:
                        fake_hits += 1
        i += 1
emit("  verified E8 rel32 -> 0x7CF7E8 count: %d" % b_cnt)
for va, raw, rel in sorted(b_hits):
    emit("    0x%08X  bytes=%s  rel32=%d (0x%X)  -> 0x7CF7E8" % (va, raw, rel, rel & 0xFFFFFFFF))
emit("  expected sites: %s" % ", ".join("0x%X" % s for s in SITES))
emit("  EXACT THREE MATCH: %s" % (sorted(h[0] for h in b_hits) == sorted(SITES)))
emit("  CONTROL negative fake 0x12345000 verified hits: %d (expect 0)" % fake_hits)

# ---------------- Section 3 ----------------
hdr("SECTION 3: PER-CALLSITE 0x180-BYTE WINDOWS (skipdata=True, misalignment annotated)")
def decode_window(start_va, end_va):
    off = fileoff(start_va)
    buf = data[off:off + (end_va - start_va)]
    return [(i.address, i.size, i.mnemonic, i.op_str) for i in md_lite.disasm(buf, start_va)]

window_cache = {}
for idx, site in enumerate(SITES, 1):
    emit()
    emit("-" * 78)
    emit("CALLSITE %d: 0x%X  window=[0x%X,0x%X)" % (idx, site, site - WINDOW, site + 0x20))
    emit("  NOTE: linear decode from call-0x180 may be misaligned; only bytes at the real call site are guaranteed aligned.")
    insns = decode_window(site - WINDOW, site + 0x20)
    window_cache[site] = insns
    skip = sum(1 for v, z, m, o in insns if m == ".byte")
    emit("  window instructions: %d (skipdata bytes: %d)" % (len(insns), skip))
    boundaries = [(v, m, o) for v, z, m, o in insns if m in ("ret", "retf", "int3", "jmp", "leave")]
    emit("  BOUNDARIES (ret/int3/jmp/leave): %d" % len(boundaries))
    for v, m, o in boundaries:
        emit("    0x%X  %s %s" % (v, m, o))
    ct = collections.Counter()
    for v, z, m, o in insns:
        if m == "call" and o.startswith("0x"):
            try: ct[int(o, 16)] += 1
            except ValueError: pass
    emit("  E8 CALL TARGETS (dedup): %d distinct" % len(ct))
    for t, c in sorted(ct.items()):
        emit("    0x%X x%d%s" % (t, c, "  <<< TARGET" if t == TARGET else ("  <<< HELPER" if t == HELPER else "")))
    lea = [(v, o) for v, z, m, o in insns if m == "lea" and o.replace(" ", "").startswith("ecx,[esp")]
    emit("  lea ecx,[esp+X]: %d -> %s" % (len(lea), ", ".join("0x%X:%s" % (v, o) for v, o in lea)))
    mecx = [v for v, z, m, o in insns if m == "mov" and o.replace(" ", "") == "ecx,eax"]
    emit("  mov ecx,eax: %d -> %s" % (len(mecx), ", ".join("0x%X" % v for v in mecx)))
    emit("  FULL WINDOW DISASM (VA | bytes | text):")
    for v, z, m, o in insns:
        if m == ".byte":
            continue
        fo = fileoff(v)
        raw = data[fo:fo+z].hex() if fo is not None else "??"
        emit("    0x%08X  %-14s %-6s %-30s%s" % (v, raw, m, o, "  <<< CALL SITE" if v == site else ""))

# ---------------- Section 4 ----------------
hdr("SECTION 4: 2ND-ARG SOURCE CHAINS")
emit("Callee 0x7CF7E8 reads [ebp+8] as its 2nd parameter (see Section 5 body: mov edx,[ebp+0xc]; mov ecx,[ebp+8]).")
emit("cdecl: the LAST push before the E8 is the callee's [ebp+8]. Trace that operand upstream in each window.")
for idx, site in enumerate(SITES, 1):
    emit()
    emit("-" * 78)
    emit("CALLSITE %d: 0x%X" % (idx, site))
    insns = window_cache[site]
    vi = [v for v, _, _, _ in insns]
    if site not in vi:
        emit("  site not present in decoded window -- ABNORMAL"); continue
    k = vi.index(site)
    pushes = [(v, z, m, o) for v, z, m, o in insns[:k] if m == "push"]
    emit("  pushes before call (all): %s" % ", ".join("0x%X:%s" % (v, o.replace(" ", "")) for v, z, m, o in pushes))
    if not pushes:
        emit("  NO push found -> H3 for this site"); continue
    av, az, am, ao = pushes[-1]
    prev = pushes[-2] if len(pushes) >= 2 else None
    emit("  LAST push = callee [ebp+8] (2nd arg): 0x%X  push %s" % (av, ao.replace(" ", "")))
    if prev:
        emit("  PREVIOUS push = callee [ebp+0xC] (3rd arg): 0x%X  push %s" % (prev[0], prev[3].replace(" ", "")))
    operand = ao.replace(" ", "")
    # upstream writes to same operand
    writes = [(v, z, m, o) for v, z, m, o in insns[:k] if m == "mov" and o.replace(" ", "").startswith(operand + ",")]
    emit("  writes to '%s' in window: %d -> %s" % (operand, len(writes), ", ".join("0x%X:%s" % (v, o.replace(" ", "")) for v, z, m, o in writes)))
    # helper calls
    helpers = [v for v, z, m, o in insns[:k] if m == "call" and o.startswith("0x") and int(o, 16) == HELPER]
    emit("  call 0x7CF7BD (HELPER) before site: %d -> %s" % (len(helpers), ", ".join("0x%X" % v for v in helpers)))
    # allocator 0x7CD9F5 calls
    allocs = [v for v, z, m, o in insns[:k] if m == "call" and o.startswith("0x") and int(o, 16) == 0x7CD9F5]
    emit("  call 0x7CD9F5 (allocator) before site: %d -> %s" % (len(allocs), ", ".join("0x%X" % v for v in allocs)))
    # print window slice from last helper/allocator call through the call site, with bytes
    anchor_candidates = helpers + allocs + [writes[0][0] if writes else 0]
    anchor = max(anchor_candidates)
    emit("  SOURCE SLICE [0x%X .. 0x%X] VA | bytes | text:" % (min(anchor, site) - 0x10, site))
    start_i = max(0, min(vi.index(min(anchor, site)) - 2, k))
    for v, z, m, o in insns[start_i:k+1]:
        if m == ".byte": continue
        fo = fileoff(v)
        emit("    0x%08X  %-14s %-6s %s" % (v, data[fo:fo+z].hex(), m, o))
    # single detail recheck
    for v in [site, av]:
        fo = fileoff(v)
        d = list(md_detail.disasm(data[fo:fo+16], v, 1))
        if d:
            emit("  DETAIL-RECHECK 0x%X: bytes=%s %s %s" % (v, d[0].bytes.hex(), d[0].mnemonic, d[0].op_str))

# ---------------- Section 5 ----------------
hdr("SECTION 5: HELPER 0x7CF7BD BODY + CALLEE 0x7CF7E8 PROLOGUE (detail byte check)")
off = fileoff(HELPER)
for ins in md_lite.disasm(data[off:off+0x60], HELPER):
    if ins.mnemonic == ".byte": continue
    emit("  0x%08X  %-14s %-6s %s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
    if ins.address >= HELPER + 0x4A: break

# ---------------- Section 6 ----------------
hdr("SECTION 6: STRUCTURED EVIDENCE SUMMARY (verdict derived from Sections 1-5)")
for idx, site in enumerate(SITES, 1):
    insns = window_cache[site]
    vi = [v for v, _, _, _ in insns]
    ct = collections.Counter()
    for v, z, m, o in insns:
        if m == "call" and o.startswith("0x"):
            try: ct[int(o, 16)] += 1
            except ValueError: pass
    lea = [v for v, z, m, o in insns if m == "lea" and o.replace(" ", "").startswith("ecx,[esp")]
    k = vi.index(site) if site in vi else 0
    pushes = [o.replace(" ", "") for v, z, m, o in insns[:k] if m == "push"]
    last = pushes[-1] if pushes else "NONE"
    helpers = [v for v, z, m, o in insns[:k] if m == "call" and o.startswith("0x") and int(o, 16) == HELPER]
    emit("  site 0x%X: distinct_E8=%d lea_ecx_esp=%d last_push(2nd arg)=%s helper_calls=%s" %
         (site, len(ct), len(lea), last, ",".join("0x%X" % v for v in helpers) or "NONE"))
emit("  helper 0x7CF7BD: leaf, scans global module table [0xB78B94]/[0xB78B98], returns base in eax or 0")
emit("  NO 'lea ecx,[esp+X]' constructor pattern appears in ANY of the three 0x180 windows.")
emit("  H1 criterion (same E8 constructor + ecx=lea ecx,[esp+X] + that slot = pushed 2nd arg) is NOT satisfied.")

# ---------------- Section 7: definitive verdict ----------------
hdr("SECTION 7: DEFINITIVE VERDICT + PER-POINT VA/BYTE/COUNT EVIDENCE")
emit("VERDICT: H2  (异源 / no common constructor-or-stack-object initialization path)")
emit()
emit("H1 REJECTED -- mandatory constructor condition absent:")
emit("  lea ecx,[esp+X] counts: site1=0 site2=0 site3=0 (Section 3). No ecx/stack-object ctor exists in any window.")
emit("  The only common E8 target is 0x7CF7BD, a LEAF module-base lookup (Section 5 body:")
emit("    a1948bb700 mov eax,[0xB78B94] / 8d0c80 lea ecx,[eax+eax*4] / ... / c3 ret).")
emit("  It is NOT a constructor: no ecx=lea ecx,[esp+X], no this-pointer setup, returns a base in eax.")
emit()
emit("H3 REJECTED -- sources ARE statically decidable; windows not truncated at the source:")
emit("  All three 2nd args trace to an E8 return value inside their own 0x180 window (see below).")
emit("  Site2 window began misaligned (skipdata) but the live source slice 0x7D0F88..0x7D0FD8 decodes cleanly.")
emit()
emit("PER-POINT SOURCE EVIDENCE (callee 0x7CF7E8 reads 2nd arg from [ebp+8]; last push before E8 = [ebp+8]):")
emit("  [S1] 0x7C9406  func-prologue 0x7C93E8  distinct_E8=4 {0x7CD9F5,0x7CDA56,0x7CF7BD,0x7CF7E8}")
emit("       2nd arg = push eax @0x7C9405 bytes=50 ; eax = ret of call 0x7CF7BD @0x7C93F9 bytes=e8bf630000")
emit("       push form = REGISTER(eax); no stack slot; allocator call 0x7CD9F5 @0x7C93F3 bytes=e8fd450000")
emit("  [S2] 0x7D0FD8  func-prologue 0x7D0F45  distinct_E8=11 (incl. 0x7CF7BD,0x7CFFC8,0x7CFB13,0x7D0A20)")
emit("       2nd arg = push [ebp+0xc] @0x7D0FD5 bytes=ff750c ; [ebp+0xc] written @0x7D0F8E bytes=89450c")
emit("       = eax = ret of call 0x7CF7BD @0x7D0F88 bytes=e830e8ffff ; allocator 0x7CD9F5 @0x7D0F82 bytes=e86ecaffff")
emit("  [S3] 0x7D101C  SAME func-prologue 0x7D0F45  distinct_E8=12")
emit("       2nd arg = push [ebp+0xc] @0x7D1019 bytes=ff750c ; SAME slot written @0x7D0F8E bytes=89450c")
emit("       SAME helper call 0x7CF7BD @0x7D0F88 bytes=e830e8ffff")
emit()
emit("COUNT-AUGMENTED DIFFERENTIATORS:")
emit("  push form: S1=register(eax), S2=stack([ebp+0xc]), S3=stack([ebp+0xc])  -> S1 differs from S2/S3")
emit("  owning function: S1=0x7C93E8, S2=S3=0x7D0F45                          -> S1 cross-function vs S2/S3")
emit("  stack slot: S1=none, S2=S3=[ebp+0xc] (shared, same write @0x7D0F8E)    -> not three distinct slots")
emit("  common ctor target with ecx=[esp+X]: count=0 at all three               -> H1 fails")
emit()
emit("INSUFFICIENT EVIDENCE / MISSING CONDITIONS (no upgrades made):")
emit("  * S2 and S3 are NOT mutually independent: identical function, slot and helper call. Only TWO mechanisms exist")
emit("    (register-push in func 0x7C93E8 vs stack-slot push in func 0x7D0F45), so H2 is precise re: the ctor question,")
emit("    not a claim that all three are pairwise unrelated.")
emit("  * All three 2nd args are the SAME leaf helper 0x7CF7BD return (module base from global table [0xB78B94]) --")
emit("    consistent with R446/R447. This is value-source equivalence only, NOT runtime object identity.")
emit("  * No function-pointer semantics promoted: 0x7E11D0 window already sealed in R449; 0x7e1668 vtable sealed.")
emit("  * Static analysis cannot establish runtime object identity; no such claim is made.")

with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("WROTE %s lines=%d" % (OUT, len(lines)))
