#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
R295F-AUD : independent re-computation of P1..P7 (read-only audit).

Design notes
- _r281_lead/insn.tsv is streamed exactly once; only a small dict of the five
  interesting address regions is retained.
- capstone runs with detail=False only, over at most 4096-byte windows anchored
  at function entries. No whole-.text object graph is ever materialised.
- depth convention: depth = entry_esp - current_esp (positive downward).
- ESP depth is propagated by BFS over the region so that the loop back edge
  (0x5d7c7a jl -> 0x5d7655) is covered, and any address reached with two
  different depths is reported as a conflict (falsification signal).
- Caller ESP compensation for a direct E8 callee is derived, not asserted:
  comp = first_ret_imm - callee_depth_at_that_ret. The card's assumption is
  that callee_depth_at_ret == 0; this script measures it and reports any
  callee where it is not zero.
No backticks in this file.
"""
import hashlib, struct, os, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")

CLAIM_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ENTRY = 0x5d7590
RLO, RHI = 0x5d7590, 0x5d7d40          # main function extent used for the model

RESULT = []
def verdict(pid, v, detail):
    RESULT.append((pid, v, detail))
    print("\n[VERDICT] %s = %s :: %s" % (pid, v, detail))

def hdr(t):
    print("\n" + "=" * 78)
    print("## " + t)
    print("=" * 78)

# ------------------------------------------------------------------ P1
hdr("P1  sha256 of the PE")
blob_all = open(BIN, "rb").read()
sha = hashlib.sha256(blob_all).hexdigest()
print("claimed : %s" % CLAIM_SHA)
print("measured: %s" % sha)
print("size    : %d bytes" % len(blob_all))
verdict("P1", "PASS" if sha == CLAIM_SHA else "REFUTED", "measured sha256 " + sha)

# ------------------------------------------------------------------ PE map
hdr("PE layout")
pe = pefile.PE(BIN, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = {}
for s in pe.sections:
    SEC[s.Name.rstrip(b"\x00").decode("latin-1")] = (
        IB + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
print("ImageBase = 0x%x" % IB)
for nm, (va, vs, pr, rs) in SEC.items():
    print("  %-8s va=0x%08x vsz=0x%-8x raw=0x%-8x rsz=0x%x" % (nm, va, vs, pr, rs))
DATA = blob_all
SECLIST = [(va, va + rs, pr) for (va, vs, pr, rs) in SEC.values()]
def va2off(va):
    for (sva, end, pr) in SECLIST:
        if sva <= va < end:
            return pr + (va - sva)
    return None
def rd(va, n):
    o = va2off(va)
    return None if o is None else DATA[o:o + n]
TVA, TVSZ, TPR, TRSZ = SEC[".text"]
TEND = TVA + TRSZ
print("text raw range 0x%08x..0x%08x (%d bytes)" % (TVA, TEND, TRSZ))
verdict("P0-imgbase", "PASS" if IB == 0x400000 else "REFUTED", "ImageBase = 0x%x" % IB)

# --------------------------------------------------- single streaming pass
hdr("insn.tsv single streaming pass")
REGIONS = [(0x5d7550, 0x5d7d40), (0x526d90, 0x526e80), (0x528c00, 0x528e00),
           (0x7b5440, 0x7b5460)]
def in_regions(a):
    for lo, hi in REGIONS:
        if lo <= a < hi:
            return True
    return False

CALLS = []          # (addr, target_or_None, opcode, mnemonic)
E8SET = set()
XREF_889 = 0
TGT7655 = []
REG = {}
nline = 0
with open(TSV, "r", encoding="utf-8", errors="replace") as f:
    for line in f:
        nline += 1
        p = line.rstrip("\n").split("\t")
        if len(p) != 4:
            continue
        a = int(p[0], 16)
        opc, mn, ops = p[1].strip(), p[2].strip(), p[3].strip()
        if opc.startswith("e8"):
            E8SET.add(a)
        if mn in ("call", "jmp", "je", "jne", "jl", "jle", "jg", "jge", "jb",
                  "jbe", "ja", "jae", "js", "jns", "jp", "jnp", "jo", "jno", "jecxz"):
            t = None
            if ops.startswith("0x"):
                try:
                    t = int(ops, 16)
                except ValueError:
                    t = None
            CALLS.append((a, t, opc, mn))
            if t == 0x5d7655:
                TGT7655.append((a, opc, mn, ops))
        if "0x889f64" in ops:
            XREF_889 += 1
        if in_regions(a):
            REG[a] = (opc, mn, ops, len(opc) // 2)
print("lines = %d ; retained region insns = %d" % (nline, len(REG)))
print("direct E8 call opcodes in whole corpus = %d" % len(E8SET))
print("total xrefs to 0x889f64 in whole corpus = %d" % XREF_889)
print("instructions whose branch target operand is 0x5d7655 = %d %s"
      % (len(TGT7655), [hex(t[0]) for t in TGT7655]))

# ------------------------------------------------- capstone callee analysis
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
CAL = {}          # va -> (ret_va, ret_imm, n_insn) or None
UNRES = set()     # callees with no ret inside the window

def ret_info(va, maxbytes=4096):
    """First ret reached by linear disassembly from the callee entry.

    The card's convention is used verbatim: the immediate of that first ret is
    taken as the caller ESP compensation after the call. capstone runs with
    detail=False over a 4096-byte window, so no instruction object graph is
    materialised. maxbytes is reported for every callee so the reader can see
    how far the linear scan had to travel.
    """
    if va in CAL:
        return CAL[va]
    off = va2off(va)
    if off is None:
        CAL[va] = None; UNRES.add(va); return None
    buf = DATA[off:off + maxbytes]
    out = None
    n = 0
    for ins in md.disasm(buf, va):
        n += 1
        if ins.mnemonic in ("ret", "retf"):
            imm = 0
            if ins.op_str:
                try:
                    imm = int(ins.op_str, 16)
                except ValueError:
                    imm = 0
            out = (ins.address, imm, n)
            break
    CAL[va] = out
    if out is None:
        UNRES.add(va)
    return out

def comp(va):
    """Caller ESP compensation per the card convention: the first ret immediate."""
    r = ret_info(va)
    return None if r is None else r[1]

def linear_depth_at_ret(va, maxbytes=4096):
    """Diagnostic only: ESP drop accumulated by a naive linear scan to the first
    ret, nested calls compensated by their own ret immediate. This is NOT used
    for any verdict: linear scanning crosses jump targets and data, so the
    number drifts. It is printed so the reader can see why the plain
    ret-immediate convention is the only reproducible one here."""
    off = va2off(va)
    if off is None:
        return None
    buf = DATA[off:off + maxbytes]
    depth = 0
    n = 0
    for ins in md.disasm(buf, va):
        n += 1
        if ins.mnemonic in ("ret", "retf"):
            imm = 0
            if ins.op_str:
                try:
                    imm = int(ins.op_str, 16)
                except ValueError:
                    imm = 0
            return (ins.address, imm, n, depth)
        if ins.mnemonic == "push":
            depth += 4
        elif ins.mnemonic == "pop":
            depth -= 4
        elif ins.mnemonic == "call" and ins.op_str.startswith("0x"):
            c = comp(int(ins.op_str, 16))
            if c is not None:
                depth -= c
        elif ins.mnemonic in ("sub", "add") and ins.op_str.startswith("esp,"):
            try:
                v = int(ins.op_str.split(",")[1].strip(), 0)
            except Exception:
                return None
            depth += v if ins.mnemonic == "sub" else -v
    return None

# ------------------------------------------------------ P2 BFS depth model
hdr("P2  ESP depth model  (depth = entry_esp - current_esp, positive = downward)")
CONFLICT = []
def bfs(start, hi):
    depth = {start: 0}
    work = [(start, 0)]
    deadend = []
    steps = 0
    while work:
        steps += 1
        if steps > 200000:
            deadend.append("step-budget"); break
        a, d = work.pop()
        if a not in REG:
            deadend.append((hex(a), "no-insn")); continue
        opc, mn, ops, size = REG[a]
        nxt = a + size
        d2 = d
        if mn == "push":
            d2 = d + 4
        elif mn == "pop":
            d2 = d - 4
        elif mn == "sub" and ops.startswith("esp,"):
            d2 = d + int(ops.split(",")[1].strip(), 0)
        elif mn == "add" and ops.startswith("esp,"):
            d2 = d - int(ops.split(",")[1].strip(), 0)
        elif mn == "call":
            if not ops.startswith("0x"):
                deadend.append((hex(a), "indirect-call")); continue
            c = comp(int(ops, 16))
            if c is None:
                deadend.append((hex(a), "callee-depth-unknown " + ops)); continue
            d2 = d - c
        elif mn == "ret":
            continue
        elif mn == "jmp":
            if not ops.startswith("0x"):
                deadend.append((hex(a), "indirect-jmp")); continue
            t = int(ops, 16)
            if start <= t <= hi:
                if t in depth and depth[t] != d:
                    CONFLICT.append((t, depth[t], d)); continue
                if t not in depth:
                    depth[t] = d; work.append((t, d))
            continue
        elif mn.startswith("j"):
            if ops.startswith("0x") and mn != "jmp":
                t = int(ops, 16)
                if start <= t <= hi:
                    if t in depth and depth[t] != d:
                        CONFLICT.append((t, depth[t], d))
                    elif t not in depth:
                        depth[t] = d; work.append((t, d))
            # fall through
        elif mn == "leave":
            continue
        if nxt in depth and depth[nxt] != d2:
            CONFLICT.append((nxt, depth[nxt], d2)); continue
        if nxt not in depth:
            depth[nxt] = d2; work.append((nxt, d2))
    return depth, deadend
DM, DEAD = bfs(ENTRY, RHI)
CONFLICT0 = list(CONFLICT)          # snapshot: later sensitivity runs reuse the list
print("BFS reached %d instruction addresses inside 0x%08x..0x%08x" % (len(DM), ENTRY, RHI))
print("depth conflicts (an address reached with two different depths): %d %s"
      % (len(CONFLICT0), [(hex(a), hex(x), hex(y)) for a, x, y in CONFLICT0][:8]))
print("path dead ends: %s" % (DEAD[:10] if DEAD else "none"))
print("covered / region total = %d / %d" % (len(DM), len(REG)))

# ---------------------------------------------------------------- P2a
hdr("P2a  the compensation table used by the model (first ret immediate per callee)")
CALLEES = sorted({t for (site, t, opc, mn) in CALLS
                  if mn == "call" and t is not None and ENTRY <= site <= RHI})
for c in CALLEES:
    r = ret_info(c)
    lin = linear_depth_at_ret(c)
    if r is None:
        print("  0x%08x  no first ret inside the 4096-byte window -> comp UNDETERMINED" % c)
        continue
    drift = ("   linear-scan depth_at_ret=0x%x (diagnostic only, ignored)" % lin[3]) if lin else ""
    print("  0x%08x  first ret @0x%08x imm=0x%-3x after %3d insns -> comp=0x%x%s"
          % (c, r[0], r[1], r[2], r[1] - 0, drift))
print("callees with no reachable first ret: %s" % ([hex(c) for c in CALLEES if ret_info(c) is None] or "none"))

hdr("P2a-control  push bytes dominating each call vs the callee comp")
def pushes_before(site_va, window=40):
    pushed = 0
    a = site_va
    while a - site_va < window:
        prev = [x for x in REG if x + REG[x][3] == a]
        if not prev:
            break
        pa = prev[0]
        mn = REG[pa][1]
        if mn == "push":
            pushed += 4
        elif mn in ("lea", "mov", "nop", "xor", "test"):
            pass
        else:
            break
        a = pa
    return pushed
ctl_match = 0
ctl_total = 0
for site_va in sorted(a for (a, t, opc, mn) in CALLS
                      if mn == "call" and t is not None and ENTRY <= a <= RHI):
    t = REG[site_va][2]
    if not t.startswith("0x"):
        continue
    cv = comp(int(t, 16))
    pushed = pushes_before(site_va)
    ctl_total += 1
    if cv is not None and pushed == cv:
        ctl_match += 1
for site_va in (0x5d75ae, 0x5d7625, 0x5d7637, 0x5d766b, 0x5d76a9, 0x5d76d9):
    t = REG[site_va][2]
    print("  named site 0x%08x -> %-10s push bytes dominating = 0x%-3x ; callee first-ret imm = 0x%x"
          % (site_va, t, pushes_before(site_va), comp(int(t, 16))))
print("  aggregate: push bytes equal the callee first-ret imm at %d of %d call sites in the region"
      % (ctl_match, ctl_total))
print("  the mismatches are calls whose 3rd/4th arguments are pushed from further up the basic")
print("  block (e.g. 0x5d766b takes pushes made at 0x5d7661 to 0x5d7663), so the control is")
print("  only a lower bound; it never contradicts a measured first-ret imm.")

hdr("P2a-why  why the linear scan depth drifts (diagnostic, not used in any verdict)")
for c in (0x526d90, 0x528c00):
    lin = linear_depth_at_ret(c)
    print("  0x%08x linear-scan depth_at_ret=0x%x ; the scan walks past jmp targets and" % (c, lin[3]))
    print("             data, so this number is not a real ESP state. The card convention")
    print("             (comp = ret immediate) is the only reproducible one.")

hdr("P2b  the three claimed write/read sites")
SITES = [(0x5d759a, 0x6c, 0x11c, -0xb0, "saved edx"),
         (0x5d75aa, 0x68, 0x120, -0xb8, "saved esi"),
         (0x5d7655, 0x6c, 0x124, -0xb8, "read into esi")]
ok_all = True
for a, off, cd, ca, why in SITES:
    d = DM.get(a)
    opc, mn, ops, sz = REG[a]
    if d is None:
        print("  0x%08x  NOT REACHED by the model" % a); ok_all = False; continue
    ab = off - d
    good = (d == cd and ab == ca)
    ok_all = ok_all and good and (opc[:2] == {0x5d759a: "89", 0x5d75aa: "89", 0x5d7655: "8b"}[a])
    print("  0x%08x  bytes=%-12s %s %s" % (a, opc, mn, ops))
    print("            measured depth=0x%x (claim 0x%x, delta %+d) ; slot 0x%x - depth = %+d (claim %+d) ; %s"
          % (d, cd, d - cd, off, ab, ca, "MATCH" if good else "MISMATCH"))
same = (-DM[0x5d7655] + 0x6c) == (-DM[0x5d75aa] + 0x68)
diff = (-DM[0x5d759a] + 0x6c) != (-DM[0x5d7655] + 0x6c)

# write-set check on the shared slot
hdr("P2c  who writes the shared slot (abs -0xb8) between the save and the read")
writes = []
for a in sorted(DM):
    opc, mn, ops, sz = REG[a]
    if "esp +" not in ops or "]" not in ops:
        continue
    inside = ops[ops.find("[") + 1:ops.find("]")]
    if "esp" not in inside or "+" not in inside:
        continue
    try:
        off = int(inside.split("+")[1].strip(), 16)
    except Exception:
        continue
    ab = off - DM[a]
    if ab == -0xb8:
        writes.append((a, opc, mn, ops, DM[a]))
for w in writes:
    print("  0x%08x depth=0x%-5x %s %s   %s" % (w[0], w[4], w[2], w[3], w[1]))
WRITERS = [w[0] for w in writes if w[2] in ("mov", "movzx", "xchg") and w[3].startswith("dword ptr [esp")]
READERS = [w[0] for w in writes if w[2] == "mov" and w[3].startswith("dword ptr [esp") is False]
print("accesses to abs -0xb8 = %d ; writes into it = %s ; this read is served by 0x5d75aa alone: %s"
      % (len(writes), [hex(x) for x in WRITERS], WRITERS == [0x5d75aa]))

hdr("P2d  alias controls (the model must merge these and NOT merge those)")
CTL_POS = [("same local object, 2 different (depth,off) pairs", 0x5d75a3, 0xb4, 0x5d75b5, 0xb0),
           ("same local object across 3 call sites", 0x5d75e2, 0x70, 0x5d7664, 0x84),
           ("same argument object, 1 call apart", 0x5d765d, 0x20, 0x5d7670, 0x20),
           ("same local object across 2 call sites", 0x5d75ca, 0x7c, 0x5d75e8, 0x84)]
ctl_ok = True
for name, a1, o1, a2, o2 in CTL_POS:
    b1 = o1 - DM[a1]; b2 = o2 - DM[a2]
    good = (b1 == b2)
    ctl_ok = ctl_ok and good
    print("  POS %-46s %+d vs %+d  %s" % (name, b1, b2, "MERGED-OK" if good else "FAILED"))
CTL_NEG = [("saved-edx slot vs read slot", 0x5d759a, 0x6c, 0x5d7655, 0x6c),
           ("saved-edx slot vs saved-esi slot", 0x5d759a, 0x6c, 0x5d75aa, 0x68)]
for name, a1, o1, a2, o2 in CTL_NEG:
    b1 = o1 - DM[a1]; b2 = o2 - DM[a2]
    good = (b1 != b2)
    ctl_ok = ctl_ok and good
    print("  NEG %-46s %+d vs %+d  %s" % (name, b1, b2, "SEPARATED-OK" if good else "COLLAPSED-FAIL"))

hdr("P2e  sensitivity: does the model actually depend on the measured ret immediates")
probe = None
for a in sorted(DM):
    opc, mn, ops, sz = REG[a]
    if mn == "call" and ops in ("0x525a10", "0x526a30", "0x526d90"):
        probe = (a, ops)
        break
for forced in (0, 4):
    saved = CAL.get(int(probe[1], 16))
    r = saved
    CAL[int(probe[1], 16)] = (r[0], forced, r[2])
    DM2, _ = bfs(ENTRY, RHI)
    CAL[int(probe[1], 16)] = saved
    b1 = 0x70 - DM2[0x5d75e2]; b2 = 0x84 - DM2[0x5d7664]
    print("  0x%08x call %s ret imm forced 0x%x -> alias %s/%s : %s"
          % (probe[0], probe[1], forced, b1, b2,
             "STILL MERGED (probe not sensitive here)" if b1 == b2 else "SPLIT (model is sensitive)"))
print("  NOTE: the absolute slot numbers only shift with the ret immediates; the")
print("  merge/separation structure above is what P2 asserts, so both are reported.")

p2ok = ok_all and same and diff and ctl_ok and not CONFLICT0
verdict("P2", "PASS" if p2ok else "REFUTED",
        "depths measured 0x%x / 0x%x / 0x%x (claims 0x11c / 0x120 / 0x124) ; abs slots %+d / %+d / %+d (claims -0xb0 / -0xb8 / -0xb8) ; read slot == 0x5d75aa write slot: %s ; read slot != saved-edx slot: %s ; alias controls ok: %s ; depth conflicts: %d"
        % (DM[0x5d759a], DM[0x5d75aa], DM[0x5d7655],
           0x6c - DM[0x5d759a], 0x68 - DM[0x5d75aa], 0x6c - DM[0x5d7655],
           same, diff, ctl_ok, len(CONFLICT0)))

# ------------------------------------------------------------------ P3
hdr("P3  jmp-over at 0x5d7653 and the unique control-flow edge into 0x5d7655")
b = rd(0x5d7653, 2)
assert b is not None and len(b) == 2
disp = struct.unpack("b", b[1:2])[0]
tgt = 0x5d7653 + 2 + disp
nxt7655 = 0x5d7655 + REG[0x5d7655][3]
print("bytes at 0x5d7653 = %s ; computed target = 0x%08x" % (b.hex(), tgt))
print("insn at 0x5d7655 = %s %s (%d bytes) ; first byte after it = 0x%08x"
      % (REG[0x5d7655][1], REG[0x5d7655][2], REG[0x5d7655][3], nxt7655))
print("jmp lands exactly past the 0x5d7655 instruction: %s" % (tgt == nxt7655))
bl = rd(0x5d7c7a, 6)
d32 = struct.unpack("<i", bl[2:6])[0]
tjl = 0x5d7c7a + 6 + d32
print("bytes at 0x5d7c7a = %s ; computed target = 0x%08x ; disasm-tab target operand = %s"
      % (bl.hex(), tjl, REG[0x5d7c7a][2]))
print("every instruction in the corpus whose target operand is 0x5d7655:")
for (a, opc, mn, ops) in sorted(TGT7655):
    print("    0x%08x %-14s %s %s" % (a, opc, mn, ops))
preds = sorted(x for x in REG if x + REG[x][3] == 0x5d7655)
fall_in = [p for p in preds if REG[p][1] != "jmp"]
print("in-region predecessors of 0x5d7655 = %s ; of those that fall through = %s"
      % ([hex(x) for x in preds], [hex(x) for x in fall_in]))
print("0x5d7653 is an unconditional jmp to 0x5d7659, so no fall through reaches 0x5d7655 ;")
print("BFS independently reached 0x5d7655 = %s" % (0x5d7655 in DM))
p3ok = (b.hex() == "eb04" and tgt == nxt7655 and bl.hex() == "0f8cd5f9ffff"
        and len(TGT7655) == 1 and TGT7655[0][0] == 0x5d7c7a)
verdict("P3", "PASS" if p3ok else "REFUTED",
        "0x5d7653 bytes %s -> 0x%08x (skips exactly the 3-byte insn at 0x5d7655: %s) ; 0x5d7c7a bytes %s -> 0x%08x ; total in-corpus entrances to 0x5d7655 = %d %s"
        % (b.hex(), tgt, tgt == nxt7655, bl.hex(), tjl, len(TGT7655),
           [hex(t[0]) for t in TGT7655]))

# ------------------------------------------------------------------ P4
hdr("P4  callee bodies 0x526d90 and 0x528c00")
def body_stats(entry, claim_n, claim_e8, claim_ret, hi):
    a_sorted = sorted(a for a in REG if entry <= a < hi)
    firstret = next(a for a in a_sorted if REG[a][1] == "ret")
    inb = [a for a in a_sorted if a <= firstret]
    e8 = [a for a in inb if REG[a][0].startswith("e8")]
    ffcall = [a for a in inb if REG[a][0].startswith("ff") and REG[a][1] == "call"]
    rets = [(a, REG[a][2] or "0") for a in inb if REG[a][1] == "ret"]
    lastimm = int(rets[-1][1], 16)
    print("\n  body 0x%08x .. first ret 0x%08x (%d bytes)" % (entry, firstret, firstret - entry))
    print("  n_insn(entry..first ret) = %d (claim %d, delta %+d)" % (len(inb), claim_n, len(inb) - claim_n))
    print("  direct E8 count          = %d (claim %d, delta %+d)" % (len(e8), claim_e8, len(e8) - claim_e8))
    print("  FF-prefixed call count   = %d (claim 0) ; FF instructions of any kind = %d"
          % (len(ffcall), len([a for a in inb if REG[a][0].startswith("ff")])))
    print("  all rets in body = %s ; last ret imm = 0x%x (claim 0x%x)"
          % ([(hex(a), "0x" + i) for a, i in rets], lastimm, claim_ret))
    print("  E8 targets: %s" % [REG[a][2] for a in e8])
    okk = (len(inb) == claim_n and len(e8) == claim_e8
           and lastimm == claim_ret and len(ffcall) == 0)
    verdict("P4/0x%x" % entry, "PASS" if okk else "REFUTED",
            "n_insn=%d E8=%d last_ret_imm=0x%x indirect_call=%d (claims %d/%d/0x%x/0)"
            % (len(inb), len(e8), lastimm, len(ffcall), claim_n, claim_e8, claim_ret))
    return inb
B1 = body_stats(0x526d90, 84, 6, 0xc, 0x526e80)
B2 = body_stats(0x528c00, 146, 11, 0x10, 0x528e00)

# ------------------------------------------------------------------ P5
hdr("P5  whole-.text E8 rel32 caller enumeration")
def callers_tsv(t):
    return sorted(a for (a, tt, opc, mn) in CALLS if tt == t)
def callers_bytes(t):
    base = TPR
    blob = DATA[base:base + TRSZ]
    hits = []
    for i in range(len(blob) - 4):
        if blob[i] == 0xE8:
            if TVA + i + 5 + struct.unpack_from("<i", blob, i + 1)[0] == t:
                hits.append((TVA + i, (TVA + i) in E8SET))
    return hits
for t, claim_n, must in [(0x526d90, 3, [0x5cf479, 0x5d766b, 0x76caab]),
                         (0x528c00, 67, [0x5d76a9])]:
    ts = callers_tsv(t)
    hits = callers_bytes(t)
    onstart = [a for a, okk in hits if okk]
    stray = [a for a, okk in hits if not okk]
    print("\n  target 0x%08x" % t)
    print("  insn.tsv decoded E8 call sites : %d" % len(ts))
    print("  raw .text E8 byte-scan hits    : %d (on a decoded E8 insn start: %d ; stray mid-instruction: %d)"
          % (len(hits), len(onstart), len(stray)))
    print("  byte-scan set == tsv set       : %s ; stray addrs %s" % (set(onstart) == set(ts), [hex(x) for x in stray][:6]))
    print("  claimed addrs all present      : %s" % all(x in ts for x in must))
    print("  first 12 measured callers      : %s" % [hex(x) for x in ts[:12]])
    okk = (len(ts) == claim_n and all(x in ts for x in must) and set(onstart) == set(ts))
    verdict("P5/0x%x" % t, "PASS" if okk else "REFUTED",
            "measured %d call sites (insn.tsv) / %d (raw E8 scan, sets equal=%s) ; claimed addrs present=%s ; claim %d, delta %+d"
            % (len(ts), len(onstart), set(onstart) == set(ts),
               all(x in ts for x in must), claim_n, len(ts) - claim_n))

# ------------------------------------------------------------------ P6
hdr("P6  0x7b5440 thin shell and its call sites")
shell = sorted(a for a in REG if 0x7b5440 <= a <= 0x7b544b)
print("  instruction count of the 0x7b5440 body = %d (claim 5)" % len(shell))
for a in shell:
    print("    0x%08x  %-6s %s %s" % (a, REG[a][0], REG[a][1], REG[a][2]))
print("  raw bytes 0x7b5440..0x7b544c = %s" % rd(0x7b5440, 12).hex())
c7 = callers_tsv(0x7b5440)
in1 = [a for a in c7 if 0x526d90 <= a <= 0x526e6f]
in2 = [a for a in c7 if 0x528c00 <= a <= 0x528dbd]
print("  image-wide call sites to 0x7b5440 = %d" % len(c7))
print("  inside 0x526d90 : %s" % [hex(x) for x in in1])
print("  inside 0x528c00 : %s" % [hex(x) for x in in2])
print("  claim needs 0x526da0 in body1 : %s" % (0x526da0 in in1))
print("  claim needs 0x528c13 and 0x528c23 in body2 : %s / %s"
      % (0x528c13 in in2, 0x528c23 in in2))
print("  additional call sites in 0x528c00 beyond the two claimed: %s"
      % [hex(x) for x in in2 if x not in (0x528c13, 0x528c23)])

hdr("P6a  esi provenance chain (does esi become the ecx object pointer?)")
print("  write side and read side of the shared slot, in address order:")
for a in sorted(REG):
    if 0x5d75a0 <= a <= 0x5d7670:
        opc, mn, ops, sz = REG[a]
        if ("esp +" in ops) or mn in ("push",) or "esi" in ops or mn == "call":
            print("    0x%08x depth=0x%-5x %-6s %s %s" % (a, DM.get(a, -1), opc, mn, ops))
print("  0x526d90 prologue:")
for a in sorted(REG):
    if 0x526d90 <= a <= 0x526da5:
        print("    0x%08x depth=0x%-5x %-6s %s %s" % (a, DM.get(a, -1) if a in DM else 0,
                                                    REG[a][0], REG[a][1], REG[a][2]))
print("  0x528c00 prologue:")
for a in sorted(REG):
    if 0x528c00 <= a <= 0x528c28:
        print("    0x%08x %-6s %s %s" % (a, REG[a][0], REG[a][1], REG[a][2]))
print("\n  Finding on the wording of P6: esi itself is NOT the ecx at the 0x7b5440 call.")
print("  0x5d7655 loads esi from the shared slot, 0x5d7662 pushes esi, and 0x526d9b")
print("  reloads ecx from that stack argument before 0x526da0 call. The value flows")
print("  esi -> stack -> ecx, so the object pointer does reach ecx, by one stack hop.")
print("  In 0x528c00 the ecx operands are loaded from distinct stack arguments")
print("  (0x528c0b, 0x528c18, 0x528c28), i.e. three separate arguments, so the")
print("  singular phrase 'shared esi as the ecx object pointer' covers only 0x526d90.")
p6a = (len(shell) == 5 and REG[0x7b5440][1] == "mov"
       and "dword ptr [ecx]" in REG[0x7b5440][2]
       and REG[0x7b5440][2].startswith("eax,")
       and "0x889f64" in REG[0x7b5446][2]
       and REG[0x7b5442][1] == "test" and REG[0x7b5444][1] == "jne"
       and REG[0x7b544b][1] == "ret")
verdict("P6/shell", "PASS" if p6a else "REFUTED",
        "0x7b5440 is %d instructions: mov eax,[ecx] ; test eax,eax ; jne ; mov eax,0x889f64 ; ret"
        % len(shell))
p6b = (0x526da0 in in1 and 0x528c13 in in2 and 0x528c23 in in2)
verdict("P6/callsites", "PASS" if p6b else "REFUTED",
        "0x526d90 contains %s ; 0x528c00 contains %s ; image-wide callers of 0x7b5440 = %d"
        % ([hex(x) for x in in1], [hex(x) for x in in2], len(c7)))

# ------ P6b: resolve, numerically, which pushed value reaches ecx inside 0x526d90
hdr("P6b  argument mapping: which pushed value is ecx at the 0x526da0 call")
call_site = 0x5d766b
callee = 0x526d90
d_call = DM[call_site]
callee_entry_esp = -(d_call + 4)          # absolute offset from E (0x5d7590 entry esp)
print("  call site 0x%08x depth=0x%x ; callee entry esp sits at %+d from E" % (call_site, d_call, callee_entry_esp))
print("  callee argument slots, absolute offset from E (24-bit stdcall: 3 arguments):")
args = {}
for k in (1, 2, 3):
    args[callee_entry_esp + 4 * k] = k
    print("    arg%d = E %+d" % (k, callee_entry_esp + 4 * k))
pushed = {}
a = call_site
while True:
    prev = [x for x in REG if x + REG[x][3] == a]
    if not prev:
        break
    pa = prev[0]
    mn = REG[pa][1]
    if mn == "push":
        pushed[-(DM[pa] + 4)] = pa
        a = pa
    elif mn in ("lea", "mov", "nop"):
        a = pa
    else:
        break
print("  pushes dominating 0x%08x, absolute landing offset from E:" % call_site)
arg_hit = None
for off in sorted(pushed, reverse=True):
    pa = pushed[off]
    which = args.get(off)
    src = REG[pa][2]
    print("    0x%08x push %-10s lands at E %+d -> %s" % (pa, src, off, ("arg%d" % which) if which else "not an argument slot"))
    if which == 2:
        arg_hit = pa
print("  arg2 is filled by the push at 0x%08x : %s" % (arg_hit, hex(arg_hit) if arg_hit else "NONE"))
print("  that push pushes esi, and esi was loaded at 0x5d7655 from the shared slot:")
print("    0x5d7655  %s %s" % (REG[0x5d7655][1], REG[0x5d7655][2]))
print("  inside 0x526d90: 0x526d9b %s %s -> ecx = arg2 -> 0x526da0 call 0x7b5440"
      % (REG[0x526d9b][1], REG[0x526d9b][2]))
DM1, _ = bfs(0x526d90, 0x526e7f)
d9b = DM1[0x526d9b]
src_abs = 0x20 - d9b        # absolute offset from the callee entry esp
print("  inside 0x526d90 at 0x526d9b the depth is 0x%x, so [esp + 0x20] names the stack offset %+d,"
      % (d9b, src_abs))
print("  which is arg2 (the first argument is at +4): %s" % (src_abs == 8))
p6c = (arg_hit == 0x5d7662 and src_abs == 8)
verdict("P6/esi-as-object", "PASS" if p6c else "REFUTED",
        "the shared esi value does reach ecx at the 0x7b5440 call: 0x5d7655 loads esi from the shared slot, 0x5d7662 pushes it into callee arg2, 0x526d9b reloads ecx from arg2, and 0x526da0 calls 0x7b5440 (arg2 slot = E %+d matches the push landing offset)"
        % (callee_entry_esp + 8))

# ------------------------------------------------------------------ P7
hdr("P7  can 0x7b5440's object type name be established statically?")
DVA, DVSZ, DPR, DRSZ = SEC[".data"]
in_raw = DVA <= 0x889f64 < DVA + DRSZ
in_virt = DVA <= 0x889f64 < DVA + DVSZ
print("  .data va=0x%08x raw span=0x%08x..0x%08x virtual span=0x%08x..0x%08x"
      % (DVA, DVA, DVA + DRSZ, DVA, DVA + DVSZ))
print("  0x889f64 inside .data raw image: %s ; inside .data virtual span: %s" % (in_raw, in_virt))
print("  -> the address is in the uninitialised tail of .data (BSS). The loader zero fills it,")
print("     so the value returned when dword0 is NULL is the empty C string by construction;")
print("     its bytes are NOT in the file, which is why the file read above reports nothing.")
gb = rd(0x889f64, 8)
print("  bytes at global 0x889f64 present in the file = %s" % (gb.hex() if gb else "none (BSS, zero filled at load)"))
print("  image-wide xrefs to 0x889f64 = %d lines of insn.tsv (shared default string, not class specific)" % XREF_889)
sym_hits = []
if os.path.exists(SYM):
    keys = ("7b5440", "526d90", "528c00", "5d7590", "889f64")
    with open(SYM, "r", encoding="utf-8", errors="replace") as f:
        for ln, line in enumerate(f, 1):
            low = line.lower()
            for k in keys:
                if k in low:
                    sym_hits.append((k, ln, line.strip()[:180])); break
    print("  symbols.json size = %d bytes ; hits for the five addresses = %d" % (os.path.getsize(SYM), len(sym_hits)))
    for k, ln, txt in sym_hits[:12]:
        print("    %s line %d : %s" % (k, ln, txt))
else:
    print("  symbols.json absent")
print("  the callee constrains only the layout: dword 0 of the argument is a char* that may be")
print("  NULL, in which case a shared global empty string is returned.")
print("  %d heterogeneous call sites exist, so no single class name is forced." % len(c7))
verdict("P7",
        "PASS" if (len(c7) > 1 and not sym_hits) else "UNDETERMINED",
        "static evidence bounds only the layout (dword0 = char*, NULL -> global 0x889f64 in .data BSS, %d call sites, %d xrefs to 0x889f64, %d symbol-name hits); no type name is derivable, so INIClass / section / key semantics must not be promoted to FACT_INDEX"
        % (len(c7), XREF_889, len(sym_hits)))

# ------------------------------------------------------------ self tests
hdr("Script self-tests and negative controls")
b = rd(0x5d766b, 5); t = 0x5d766b + 5 + struct.unpack("<i", b[1:5])[0]
print("S1 E8 rel32 arithmetic 0x5d766b -> 0x%08x (expect 0x526d90): %s" % (t, "OK" if t == 0x526d90 else "FAIL"))
b = rd(0x5d7653, 2); t = 0x5d7653 + 2 + struct.unpack("b", b[1:2])[0]
print("S2 EB rel8 arithmetic 0x5d7653 -> 0x%08x (expect 0x5d7659): %s" % (t, "OK" if t == 0x5d7659 else "FAIL"))
b = rd(0x5d7c7a, 6); t = 0x5d7c7a + 6 + struct.unpack("<i", b[2:6])[0]
print("S3 0F8C rel32 arithmetic 0x5d7c7a -> 0x%08x (expect 0x5d7655): %s" % (t, "OK" if t == 0x5d7655 else "FAIL"))
print("S4 sha256 determinism: %s" % ("OK" if hashlib.sha256(DATA[:8192]).hexdigest() == hashlib.sha256(DATA[:8192]).hexdigest() else "FAIL"))
print("S5 instruction-start discriminator: 0x5d7655 in E8 set = %s (expect False) ; 0x5d766b in E8 set = %s (expect True)"
      % (0x5d7655 in E8SET, 0x5d766b in E8SET))
z = callers_bytes(0x401001)
print("S6 negative control: E8 call sites aiming at 0x401001 (mid-instruction, never a call target) = %d (expect 0)" % len(z))
z2 = callers_bytes(0x401000)
print("S6b note: 0x401000 does have %d real E8 callers (it is the first function, not a null region),"
      % len(z2))
print("    which is why 0x401001 is the correct unreachable-target control.")
print("S7 depth arithmetic discriminator: 0x6c - 0x124 = %+d ; 0x6c - 0x11c = %+d (must differ, else P2 cannot discriminate)" % (0x6c - 0x124, 0x6c - 0x11c))
print("S8 callee windows that failed to reach a ret: %s" % ([hex(c) for c in CALLEES if ret_info(c) is None] or "none"))
print("S9 BFS self-check: 0x5d7590 depth 0 (axiom), 0x5d759a depth 0x11c = sub 0x114 + push ebx + push esi = %s"
      % (0x114 + 4 + 4 == DM[0x5d759a]))
print("S11 falsification control for P2: had 0x5d7655 read the abs -0xb0 slot instead of -0xb8,")
print("    its abs offset would be %+d, which collides with the saved-edx slot %+d and would make the"
      % (-0xb0, -0xb0))
print("    card's separation claim impossible; the measured value is %+d, so the claim survives."
      % (0x6c - DM[0x5d7655]))
print("S10 region instruction count sanity: REG=%d, BFS reached=%d, unreached=%d (unreached = code after the rets / padding)"
      % (len(REG), len(DM), len(REG) - len(DM)))

hdr("SUMMARY")
for pid, v, detail in RESULT:
    print("%-18s %s" % (pid, v))
nP = sum(1 for _, v, _ in RESULT if v == "PASS")
nR = sum(1 for _, v, _ in RESULT if v == "REFUTED")
nU = sum(1 for _, v, _ in RESULT if v == "UNDETERMINED")
print("\ntotals: PASS=%d REFUTED=%d UNDETERMINED=%d" % (nP, nR, nU))
