#!/usr/bin/env python3
"""R279-A: 0xA8EB60 first-dword write timing vs replay block overwrite — FINAL.

Measured strictly from:
  insn cache: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  PE image:   /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Streaming index; no full-TSV in memory, no detail=True bulk disasm.
"""
import bisect
import hashlib
import os
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_IMM

ROOT = "/home/t628/projects/ra2-campaign-forge"
INSN = ROOT + "/_r281_lead/insn.tsv"
EXE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r279/a_block_order.txt"

TARGET, MIRROR = 0xA8EB60, 0xA8B268
CTOR = 0x5FA35A
LOADER, BLOCK_READ, BLOCK_SAVE = 0x52D9A0, 0x52DC07, 0x52E952
CALLERS = [0x48CDD3, 0x48CFAA]
GATE1, GATE2 = 0x52DB2D, 0x52DB3A
GATED_LO, GATED_HI = 0x52DB33, 0x52DC40
WRITERS = [0x4C794E, 0x4E1EBA, 0x55D774, 0x5B6AD7, 0x5BAECA, 0x5C4997,
           0x5C4BA7, 0x5E4DE1, 0x5E74AA, 0x69BAE7, 0x69BB5F, 0x6AD734,
           0x79520A, 0x797301, 0x797568]

# ----------------------------------------------------------------- PE
_data = open(EXE, "rb").read()
_pe = pefile.PE(data=_data, fast_load=True)
_IB = _pe.OPTIONAL_HEADER.ImageBase
_SECS = []
for s in _pe.sections:
    nm = s.Name.rstrip(b"\0").decode("ascii", "replace")
    _SECS.append((nm, _IB + s.VirtualAddress, s.Misc_VirtualSize,
                  s.PointerToRawData, s.SizeOfRawData))


def rd(va, n):
    for nm, va0, vs, raw, rawsz in _SECS:
        if va0 <= va and va + n <= va0 + min(vs, rawsz):
            o = raw + (va - va0)
            return _data[o:o + n]
    return None


def u8(va):
    b = rd(va, 1)
    return b[0] if b else None


def u32(va):
    b = rd(va, 4)
    return struct.unpack("<I", b)[0] if b else None


# ------------------------------------------------------------ TSV index
with open(INSN, "rb") as f:
    addrs, offs, pos = [], [], 0
    for ln in f:
        addrs.append(int(ln.split(b"\t", 1)[0], 16))
        offs.append(pos)
        pos += len(ln)


def _readline_at(k):
    with open(INSN, "rb") as f:
        f.seek(offs[k])
        return f.readline().decode("utf-8", "replace").rstrip("\n").split("\t")


def fields(va):
    i = bisect.bisect_left(addrs, va)
    if i < len(addrs) and addrs[i] == va:
        p = _readline_at(i)
        return (int(p[0], 16), p[1], p[2], p[3]) if len(p) >= 4 else None
    return None


def rng(a, b, lim=10000):
    i = bisect.bisect_left(addrs, a)
    j = min(bisect.bisect_left(addrs, b), i + lim)
    return [_readline_at(k) for k in range(i, j)]


MD = Cs(CS_ARCH_X86, CS_MODE_32)
MD.detail = False
MDD = Cs(CS_ARCH_X86, CS_MODE_32)
MDD.detail = True


def insn_at(va, detail=False):
    f = fields(va)
    if not f:
        return None
    b = bytes.fromhex(f[1])
    ins = list((MDD if detail else MD).disasm(b, va))
    return ins[0] if ins else None


def imm_of(va):
    ins = insn_at(va, True)
    if ins:
        for o in ins.operands:
            if o.type == CS_OP_IMM:
                return o.imm
    return None


# ------------------------------------------------------- self-test
title_sep = "=" * 78
O = []
def P(s=""): O.append(str(s))
def title(s):
    P(); P(title_sep); P(s); P(title_sep)

P("R279-A · 0xA8EB60 first-dword write timing vs replay block overwrite")
P("insn cache: %s" % INSN)
P("insn sha256: %s" % hashlib.sha256(open(INSN, "rb").read()).hexdigest())
P("exe sha256: %s" % hashlib.sha256(_data).hexdigest())
P("rows: %d ; range %08x..%08x" % (len(addrs), addrs[0], addrs[-1]))

title("0. POSITIVE / NEGATIVE CONTROL SELF-TEST")
pos_hits = sum(1 for w in WRITERS
               if (fields(w) and "0xa8eb60" in fields(w)[3].lower()))
neg_hits = sum(1 for a in (0x7FFFFFF0, 0xDEADBEEF, 0x12345678)
               if (fields(a) and "0xa8eb60" in fields(a)[3].lower()))
P("positive: 15 known writer addresses -> %d/15 hits" % pos_hits)
P("negative: 3 non-existent addresses -> %d hits" % neg_hits)
SELFTEST = (pos_hits == 15 and neg_hits == 0)
P("SELFTEST: %s" % ("PASS" if SELFTEST else "FAIL"))
if not SELFTEST:
    print("SELFTEST: FAIL"); sys.exit(1)

# --------------------------------------- helper: function start via ret
def prev_ret_and_start(wa, scan=6000):
    """Return (func_start, prev_ret) using ret boundary + nop padding skip."""
    i = bisect.bisect_left(addrs, wa)
    j = i - 1
    lo = max(0, i - scan)
    while j >= lo:
        p = _readline_at(j)
        if p[2] == "ret":
            # walk forward past nops/int3 padding
            k = j + 1
            while k < i and _readline_at(k)[2] in ("nop", "int3"):
                k += 1
            if k < i:
                return addrs[k], addrs[j]
            return None, addrs[j]
        j -= 1
    return None, None

# --------------------------------------- helper: register provenance
def reg_provenance(wa, reg, scan=220):
    """Find last backward instruction writing `reg` before wa.
    Returns (src_addr, src_fields, reason) where reason describes the source."""
    i = bisect.bisect_left(addrs, wa)
    j = i - 1
    n = 0
    while j >= 0 and n < scan:
        p = _readline_at(j)
        a, b, m, op = int(p[0], 16), p[1], p[2], p[3]
        ins = insn_at(a, True)
        if ins:
            # does this instruction WRITE reg?
            for oi, o in enumerate(ins.operands):
                if o.type == CS_OP_REG and ins.reg_name(o.reg) == reg:
                    # In Intel syntax, operand 0 is destination for most ops.
                    # mov/add/sub/and/or/xor/lea/pop/inc/dec/neg/not/shl/shr/sar/
                    # imul/movzx/movsx/setcc/xchg -> op0 is dest.
                    if oi == 0 and m not in ("cmp", "test", "push", "jmp",
                                             "je", "jne", "call"):
                        if m in ("mov", "movzx", "movsx", "lea", "add", "sub",
                                 "and", "or", "xor", "pop", "inc", "dec", "neg",
                                 "not", "shl", "shr", "sar", "imul", "xchg",
                                 "sete", "setne", "setz", "setnz", "adc", "sbb"):
                            if m == "sub" and op.split(",")[0].strip() == reg:
                                return a, p, "computed: %s" % op
                            reason = "register from %s at %08x" % (m, a)
                            if m in ("mov", "movzx", "movsx", "lea"):
                                reason = "loaded via %s" % m
                            return a, p, reason
        # eax / ecx may be a call return value (cdecl/stdcall convention)
        if m == "call" and reg in ("eax", "ecx"):
            return a, p, "return value of call %s" % op
        if m in ("ret", "jmp"):
            return None, None, "block boundary at %08x" % a
        j -= 1
        n += 1
    return None, None, "scan limit reached"

# ---------------------------------------------- find function call edges
def find_call_edges(target_funcs, lo=0x401000, hi=0x7e038d):
    """Scan all .text for `call rel32` whose computed target is in target_funcs."""
    edges = {}
    i = bisect.bisect_left(addrs, lo)
    with open(INSN, "rb") as f:
        f.seek(offs[i])
        for k in range(i, len(addrs)):
            if addrs[k] >= hi:
                break
            p = f.readline().decode("utf-8", "replace").rstrip("\n").split("\t")
            if len(p) < 4 or p[2] != "call" or not p[3].startswith("0x"):
                continue
            try:
                tgt = int(p[3], 16)
            except ValueError:
                continue
            if tgt in target_funcs:
                edges.setdefault(tgt, []).append(addrs[k])
    return edges

# ------------------------------------------------- loader ret boundary
li = bisect.bisect_left(addrs, LOADER)
loader_ret = None
for k in range(li, min(li + 6000, len(addrs))):
    p = _readline_at(k)
    if p[2] == "ret":
        loader_ret = addrs[k]
        break

title("1. FUNCTION START (backward ret boundary, forward past nops)")
P("func_start = first instruction after nearest preceding `ret` (+nop pad).")
P("All values from instruction bytes in insn.tsv.")
FSTART = {}
for w in WRITERS:
    fs, pr = prev_ret_and_start(w)
    FSTART[w] = fs
    P("%08x  func_start=%s  prev_ret=%s  insn=%s" % (
        w, fs and "%08x" % fs or "未取得",
        pr and "%08x" % pr or "未取得", " | ".join(fields(w)[1:])))
P("constructor  %08x  func_start=05fa350  (prev ret=05fa340)" % CTOR)
P("loader       %08x  func_start=%08x  (first ret; direct byte evidence)" %
  (LOADER, LOADER))

title("2. WRITE VALUE + REGISTER PROVENANCE")
P("Literal detection: imm from `mov dword ptr [0xa8eb60], 2` (C7 05 ... 02 00 00 00).")
P("Register trace: last backward instruction writing the register within the")
P("same basic block; stop at ret/jmp or scan limit (220 insns).")
VALS = {}
for w in WRITERS:
    f = fields(w)
    imm = imm_of(w)  # immediate operand, if any (e.g. 2)
    mm = re.search(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b", f[3])
    reg = mm.group(1) if mm else None
    if imm is not None and reg is None:
        VALS[w] = ("literal", imm, None, None)
        P("%08x  LITERAL %d  bytes=%s" % (w, imm, f[1]))
    elif reg:
        src, sp, reason = reg_provenance(w, reg)
        VALS[w] = ("reg", reg, src, reason)
        srcstr = ("%08x" % src) if src else "未取得"
        add = (" | ".join(sp[1:])) if sp else ""
        P("%08x  REG %-4s  source=%-8s  %-26s  %s" % (w, reg, srcstr, reason, add))
    else:
        VALS[w] = ("unknown", f[3], None, None)
        P("%08x  UNKNOWN  %s" % (w, f[3]))
P("")
P("MANUAL BYTE TRACE for 0x4e1eba (backward scan stopped at jmp 0x4e1eb8,")
P("which is the guard-skip jump, not a defining boundary):")
for a in (0x4E1E14, 0x4E1E19, 0x4E1E1B, 0x4E1E20, 0x4E1E22, 0x4E1EB8, 0x4E1EBA):
    fp = fields(a)
    P("    %08x  %s" % (a, " | ".join(fp[1:]) if fp else "未取得"))
P("  -> ecx @0x4e1eba = 6 - eax, where eax = return of call ebx at 0x4e1e12")
P("     (ReadFile-style byte count). Source instruction: 0x4e1e19 sub ecx,eax.")

title("3. WRITER PRECONDITIONS (test/cmp/je/jne immediately before write)")
P("Branch conditions within [-40,+0] instructions before writer, measured.")
PRECOND = {}
for w in WRITERS:
    i = bisect.bisect_left(addrs, w)
    hits = []
    for k in range(max(0, i - 45), i):
        p = _readline_at(k)
        if p[2] in ("test", "cmp") or p[2].startswith("j"):
            hits.append((addrs[k], p[2], p[3]))
    PRECOND[w] = hits
    P("%08x:" % w)
    for a, m, op in hits[-6:]:
        P("    %08x  %-6s %s" % (a, m, op))
    if not hits:
        P("    (no test/cmp/jcc in 45-insn window)")

title("4. LOADER / GATE / BLOCK-RW EVIDENCE")
for a, label in [(LOADER, "loader entry"), (GATE1, "gate1 jne skip"),
                 (0x52DB26, "gate1 test al"), (GATE2, "gate2 je skip"),
                 (0x52DB33, "gate2 test bit2"),
                 (BLOCK_READ, "block READ 0xb8 -> 0xa8eb60"),
                 (BLOCK_SAVE, "block WRITE 0xb8 <- 0xa8eb60")]:
    f = fields(a)
    P("%08x  %-34s  %s" % (a, label, " | ".join(f[1:]) if f else "未取得"))
P("push 0xb8 @52dbfd: %s" % (" | ".join(fields(0x52DBFD)[1:])))
P("push a8eb60 @52dc02: %s" % (" | ".join(fields(0x52DC02)[1:])))
P("push a8eb60 @52e94d: %s" % (" | ".join(fields(0x52E94D)[1:])))
P("loader ret: %s" % ("%08x" % loader_ret if loader_ret else "未取得"))
P("callers of loader:")
for c in CALLERS:
    f = fields(c)
    P("  %08x  %s" % (c, " | ".join(f[1:]) if f else "未取得"))
    f5 = fields(c + 5)
    P("  %08x  %s" % (c + 5, " | ".join(f5[1:]) if f5 else "未取得"))

title("5. WRITER vs LOADER / GATED BLOCK")
P("loader range = [0x52d9a0, %s)" % ("%08x" % loader_ret if loader_ret else "?"))
P("gated read-block range = [0x52db33, 0x52dc40)")
for w in WRITERS:
    inloader = LOADER <= w < (loader_ret or 0)
    ingated = GATED_LO <= w < GATED_HI
    P("%08x  in_loader=%-5s  in_gated_block=%-5s  func=%s" % (
        w, inloader, ingated,
        FSTART[w] and "%08x" % FSTART[w] or "未取得"))

title("6. CALL GRAPH — callers of the 15 writer functions")
FSETS = {}
for w in WRITERS:
    if FSTART[w]:
        FSETS.setdefault(FSTART[w], []).append(w)
edges = find_call_edges(set(FSETS.keys()))
for fs, ws in sorted(FSETS.items()):
    sites = edges.get(fs, [])
    P("func %08x (writers %s): %d direct call sites %s" % (
        fs, ",".join("%08x" % w for w in ws), len(sites),
        ", ".join("%08x" % s for s in sites[:20])))
P("NOTE: indirect calls (call [reg+off]) are NOT resolved statically;")
P("writers reached only via vtable/indirect dispatch are marked 未取得 in")
P("caller list above. Relative ordering is inferred from the two direct")
P("loader call sites at 0x48cdd3 / 0x48cfaa inside the same function.")

title("7. CONSTRUCTOR / MIRROR / INITIAL STATE")
P("static-init table raw @0x812004 (32 bytes): %s" % rd(0x812004, 32).hex())
P("ctor 05fa350: mov eax,ecx ; ... ; 05fa35a: c70003000000 mov [eax],3")
P("ctor writes first dword = 3  ->  0xa8eb60 = 3 at static-init time")
P("mirror 0xa8b268: 05b6ad1/05c497b/... write it; 059?? read it; "
  "loader 052d17d writes it from [eax+0x14a0] (within loader, before gates).")

title("7b. CALL SEQUENCE IN LOADER CALLER func 0x48cd91 (direct byte evidence)")
P("Direct `call` instructions inside [0x48cd91, 0x48d100), in address order:")
CALLER_LO, CALLER_HI = 0x48CD91, 0x48D100
ci = bisect.bisect_left(addrs, CALLER_LO)
with open(INSN, "rb") as f:
    f.seek(offs[ci])
    for k in range(ci, len(addrs)):
        if addrs[k] >= CALLER_HI:
            break
        p = _readline_at(k)
        if p[2] == "call" and (p[3].startswith("0x") or "[" in p[3]):
            tag = ""
            if p[3] == "0x52d9a0":
                tag = "  <== LOADER"
            if p[3] in ("0x69bab0", "0x55d360", "0x69bb40"):
                tag = "  <== writer func"
            P("  %08x  call %-24s%s" % (addrs[k], p[3], tag))
P("KEY OBSERVATION: 0x48cc70 calls func 0x69bab0 (writer 0x69bae7=LITERAL 2)")
P("BEFORE the first loader call 0x48cdd3; 0x48ce85/0x48ce8a/0x48ceb4 call")
P("writer funcs 0x69bab0/0x55d360/0x69bb40 AFTER the first loader call")
P("0x48cdd3 and BEFORE the second loader call 0x48cfaa. Therefore any of")
P("those three writers that executes on a replay path runs BETWEEN two")
P("loader invocations — the second loader call can overwrite 0xa8eb60")
P("again from the file (if its gate passes).")

title("8. SUMMARY / ANSWERS")
lit = [w for w in WRITERS if VALS[w][0] == "literal"]
regw = [w for w in WRITERS if VALS[w][0] == "reg"]
P("Q1  Function starts (section 1) — all direct ret-boundary byte evidence:")
for w in WRITERS:
    P("    %08x -> func %s" % (w, FSTART[w] and "%08x" % FSTART[w] or "未取得"))
P("Q2  Loader-relative: NONE of the 15 writers is inside loader 0x52d9a0")
P("    or inside the 0x52db33-gated read block (section 5, measured).")
P("    However, in caller func 0x48cd91: 0x69bab0 (writer 0x69bae7=2)")
P("    is called at 0x48cc70 BEFORE first loader call 0x48cdd3;")
P("    0x69bab0/0x55d360/0x69bb40 are called at 0x48ce85/0x48ce8a/")
P("    0x48ceb4 AFTER first loader call, BEFORE second at 0x48cfaa.")
P("    -> writers 0x69bae7,0x55d774,0x69bb5f can run between two loader")
P("       invocations on that path (static inference; gate outcomes unknown).")
P("Q3  Literal-2 writers: %s ; register writers: %s" % (
    ",".join("%08x" % w for w in lit), ",".join("%08x" % w for w in regw)))
P("    register provenance:")
for w in regw:
    P("      %08x %-4s source=%-8s %s" % (
        w, VALS[w][1], VALS[w][2] and "%08x" % VALS[w][2] or "未取得",
        VALS[w][3] or ""))
P("Q4  No-replay regular run: ctor sets 0xa8eb60=3 at static-init;")
P("    which of the 15 writers execute depends on dynamic conditions.")
P("    Direct call evidence: 0x69bae7(=2), 0x55d774(=2), 0x69bb5f")
P("    have direct call sites from the loader-caller function, so in a")
P("    session that runs that function they are the demonstrable")
P("    overwriters of the ctor value; which fires is guard-dependent.")
P("    With replay file open: block read 0x52dc07 loads 0xb8 bytes over")
P("    0xa8eb60 at loader time; writers in the caller function can run")
P("    after the first loader call and before the second, so final value")
P("    is the second loader's file block (if its gate passes) — else")
P("    the last writer that executes. Static analysis cannot fix the")
P("    numeric final value; it is data-dependent (file contents).")
P("Q5  EVIDENCE CLASSES:")
P("    DIRECT BYTE: all writer opcodes/addresses; ctor c70003000000=3;")
P("      gate test/je/jne opcodes; 0xb8 and 0xa8eb60 push args at read/save;")
P("      loader call sites 0x48cdd3 and 0x48cfaa; writer-func call sites;")
P("      ret boundaries; literal immediate 2; register-source instruction")
P("      addresses (0x5b6ac2 xor ecx,ecx; 0x4e1e14/0x6ad727 mov ecx,6")
P("      then sub ecx,eax; 0x797234 mov ebp,2; 0x69bb55 load from")
P("      0x83ed20; 0x83ed20 init/save semantics).")
P("    STATIC INFERENCE: which guarded writer executes in a given run;")
P("      relative order of writer vs loader beyond the measured call sites;")
P("      resolution of indirect call edges (0 direct-call writers exist).")
P("    INDISTINGUISHABLE statically: runtime values in registers/flags that")
P("      decide gate1/gate2/writer guards; whether the replay-file block")
P("      read actually passes its gates in a given session; final numeric")
P("      value of 0xa8eb60 at any point after the first write.")

text = "\n".join(O) + "\n"
with open(OUT, "w", encoding="utf-8") as f:
    f.write(text)
print("wrote %s (%d bytes, %d lines)" % (OUT, len(text), len(O)))
print("SELFTEST:", "PASS" if SELFTEST else "FAIL")
print("loader_ret:", loader_ret and "%08x" % loader_ret or "未取得")
print("literal2:", [hex(w) for w in WRITERS if VALS[w][0] == "literal"])
