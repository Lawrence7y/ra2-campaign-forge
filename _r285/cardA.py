#!/usr/bin/env python3
# R285-A-SUBOBJ / cardA.py -- one-shot evidence collector with positive/negative controls.
# Discipline: full .text linear scan = disasm_lite + skipdata; no detail=True bulk disasm.
# Entry detection: instruction-boundary aware (raw c3/c2/cc bytes inside immediates are rejected).
import os, re, sys, hashlib
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
BIN = os.path.join(ROOT, "ra2bench/gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r285")
TXT = os.path.join(OUTDIR, "cardA.txt")

DISPS = {0x5518, 0x551c, 0x5520, 0x5524, 0x5528, 0x552c,
         0x5530, 0x5534, 0x5538, 0x553c, 0x5540, 0x5544, 0x5546}
CTRL = 0x5f5f5f

raw = open(BIN, "rb").read()
pe = pefile.PE(BIN, fast_load=True)
sec = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
TEXT_VA = pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress
TEXT_OFF = sec.PointerToRawData
TEXT_SIZE = sec.SizeOfRawData
text = raw[TEXT_OFF:TEXT_OFF + TEXT_SIZE]

def off(va):
    return va - TEXT_VA

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata = True

def dis(va, nbytes):
    return list(md.disasm_lite(text[off(va):off(va) + nbytes], va))

def is_push(op):
    return op in ("push", "pushf", "pushad")

def find_entry(anchor):
    """Walk back over ret/c2/cc bytes; skip following nops; require a push/sub-esp
    prologue, a clean (no .byte) linear path to `anchor`, and a ret after it."""
    cands = []
    for i in range(off(anchor) - 1, max(0, off(anchor) - 0x2000), -1):
        b = raw[TEXT_OFF + i]
        if b == 0xc3:
            boundary = TEXT_VA + i + 1
        elif b == 0xc2:
            boundary = TEXT_VA + i + 3
        elif b == 0xcc:
            boundary = TEXT_VA + i + 1
        else:
            continue
        if boundary > anchor:
            continue
        s = boundary
        while text[off(s)] in (0x90, 0xcc):
            s += 1
        if s >= anchor:
            continue
        # prologue gate: first decoded instruction must be push or sub esp
        probe = list(md.disasm_lite(text[off(s):off(s) + 16], s))
        if not probe or not (is_push(probe[0][2]) or
                             (probe[0][2] == "sub" and "esp" in probe[0][3])):
            continue
        ins = list(md.disasm_lite(text[off(s):off(anchor) + 0x100], s))
        if any(m.startswith(".byte") for a, _, m, _ in ins if a < anchor):
            continue
        if not any(a == anchor for a, _, _, _ in ins):
            continue
        if not any(m == "ret" for a, _, m, _ in ins if a >= anchor):
            continue
        cands.append(s)
    return max(cands) if cands else None

def parse_disp(opstr):
    mm = re.match(r"^(?:dword ptr |qword ptr |byte ptr |word ptr )?(\w+), \[([^\]]+)\]$", opstr)
    if not mm:
        return None
    inside = mm.group(2).strip()
    m2 = re.fullmatch(r"(\w+)(?: \+ (0x[0-9a-f]+))?", inside)
    if m2:
        return int(m2.group(2), 16) if m2.group(2) else 0
    m3 = re.fullmatch(r"(\w+)(?: \+ \w+\*(?:1|2|4|8))? \+ (0x[0-9a-f]+)", inside)
    if m3:
        return int(m3.group(2), 16)
    return None

lines = []
def P(s=""):
    lines.append(str(s))
    print(s)

def dump(ins):
    for a, sz, m, o in ins:
        P("  %08x: %-20s %-7s %s" % (a, text[off(a):off(a) + sz].hex(), m, o))

checks = []
def chk(name, cond, detail=""):
    checks.append((name, bool(cond)))
    P("  %-38s %s%s" % (name, "PASS" if cond else "FAIL", (" | " + detail) if detail else ""))

P("== R285-A-SUBOBJ cardA evidence ==")
P("binary=%s" % BIN)
P("sha256=%s size=%d" % (hashlib.sha256(raw).hexdigest(), len(raw)))
P(".text VA=0x%x raw_off=0x%x size=0x%x end=0x%x" %
  (TEXT_VA, TEXT_OFF, TEXT_SIZE, TEXT_VA + TEXT_SIZE))
P("scan discipline: disasm_lite + skipdata=True for all linear scans; detail=False throughout")
P("entry discipline: raw c3/c2/cc bytes inside immediates are rejected; require push/sub-esp prologue + clean path to anchor")

# ---------------- T1 ----------------
P("\n=== T1: function containing the 0x6d0200..0x6d0260 region ===")
e1 = find_entry(0x6d0239)
P("anchor=0x6d0239 (lea eax,[esi+0x5518], a true instruction boundary)")
P("entry VA = %s" % ("0x%08x" % e1 if e1 else "NOT_FOUND"))
t1_full = []
if e1:
    t1_full = []
    for a, sz, m, o in dis(e1, off(0x6d0260) - off(e1) + 0x40):
        t1_full.append((a, sz, m, o))
        if m == "ret":
            break
    P("-- full function: entry -> first ret (%d insns, ret@0x%08x) --" %
      (len(t1_full), t1_full[-1][0]))
    dump(t1_full)
    P("-- exact 0x6d0200..0x6d0260 window (aligned from 0x6d01d0) --")
    dump([x for x in dis(0x6d01d0, 0x90) if 0x6d0200 <= x[0] < 0x6d0260])
    P("-- [esi+0x5518] vs [esp+0x10] relationship --")
    for a, sz, m, o in t1_full:
        if "0x5518" in o or "esp + 0x10" in o:
            P("  %08x: %-7s %s" % (a, m, o))
    m1 = {a: (m, o) for a, _, m, o in t1_full}
    chk("T1 entry == 0x6cfe20", e1 == 0x6cfe20, "TabClass ctor")
    chk("T1 saves this to [esp+0x10]", 0x6cfe27 in m1 and
        m1[0x6cfe27][0] == "mov" and "esp + 0x10" in m1[0x6cfe27][1])
    chk("T1 reloads [esp+0x10] into esi before lea", 0x6d022a in m1 and
        m1[0x6d022a][0] == "mov" and "esp + 0x10" in m1[0x6d022a][1])
    chk("T1 computes this+0x5518", 0x6d0239 in m1 and "0x5518" in m1[0x6d0239][1])
    chk("T1 first ret == 0x6d024d", t1_full[-1][0] == 0x6d024d)
    # callee nature
    cal = dis(0x637060, 0x20)[:2]
    P("-- callee 0x637060 (called at 0x6d0241) --")
    dump(cal)
    chk("callee is global-store leaf", cal[0][2] == "mov" and "0xac4b80" in cal[0][3] and cal[1][2] == "ret")

# ---------------- T2 ----------------
P("\n=== T2: function containing 0x6d0382 ===")
e2 = find_entry(0x6d0382)
P("entry VA = %s" % ("0x%08x" % e2 if e2 else "NOT_FOUND"))
if e2:
    head2 = dis(e2, 0x80)
    P("-- first 0x80 bytes (%d insns) --" % len(head2))
    dump(head2)
    P("-- ebp / ecx / 0x5520 lines --")
    for a, sz, m, o in head2:
        if "ebp" in o or "ecx" in o:
            P("  %08x: %-7s %s" % (a, m, o))
    P("-- tail around 0x6d0382 --")
    dump([x for x in dis(0x6d037a, 0x1e)])
    chk("T2 entry == 0x6d02b0", e2 == 0x6d02b0)
    m2 = {a: (m, o) for a, _, m, o in head2}
    chk("T2 ebp = this (mov ebp,ecx)", 0x6d02b9 in m2 and
        m2[0x6d02b9] == ("mov", "ebp, ecx"))
    m2tail = {a: (m, o) for a, _, m, o in dis(0x6d037a, 0x1e)}
    chk("T2 [ebp+0x5520] zeroed", 0x6d0382 in m2tail and
        m2tail[0x6d0382][0] == "mov" and "0x5520" in m2tail[0x6d0382][1] and
        m2tail[0x6d0382][1].rstrip().endswith(", 0"))

# ---------------- T3/T4/CTRL: ONE full linear scan ----------------
P("\n=== T3/T4/CTRL: single full .text disasm_lite skipdata scan ===")
lea_call = []
t4_hits = []
ctrl_hits = []
parse_skip = 0
prev = None
count = 0
for a, sz, m, o in md.disasm_lite(text, TEXT_VA):
    count += 1
    if re.search(r"\[[^\]]*\b0x551c\b[^\]]*\]", o):
        t4_hits.append((a, m, o))
    if prev is not None and m == "call":
        if prev[1] in DISPS:
            lea_call.append((prev[0], prev[1], prev[2], a, o))
        if prev[1] == CTRL:
            ctrl_hits.append((prev[0], prev[2], a, o))
    if m == "lea":
        d = parse_disp(o)
        if d is not None:
            prev = (a, d, o)
        else:
            parse_skip += 1
            prev = None
    else:
        prev = None
P("scanned_insns=%d parse_skipped_lea=%d" % (count, parse_skip))

P("-- T3: lea reg,[reg+disp32] IMMEDIATELY followed by call --")
P("   count=%d" % len(lea_call))
for la, d, lop, ca, cop in lea_call:
    P("  lea@%08x disp=0x%x  %-34s -> call@%08x %s" % (la, d, lop, ca, cop))
for d in sorted(DISPS):
    P("  disp 0x%x : %d" % (d, sum(1 for x in lea_call if x[1] == d)))

P("-- T4: every [reg+0x551c] operand in .text --")
P("   count=%d" % len(t4_hits))
for a, m, o in t4_hits:
    tag = " [lea ecx = ctor this, excluded from field access]" if (m == "lea" and o.startswith("ecx,")) else ""
    P("  %08x: %-7s %s%s" % (a, m, o, tag))
non_ctor = [x for x in t4_hits if not (x[1] == "lea" and x[2].startswith("ecx,"))]
P("   non-(lea ecx) count=%d" % len(non_ctor))
chk("T4: no scalar read/write of [reg+0x551c]", len(non_ctor) == 0)
chk("T3: +0x551c has direct lea+call ctors", any(x[1] == 0x551c for x in lea_call))
chk("T3: +0x5528/+0x553c have lea+call ctors",
    any(x[1] == 0x5528 for x in lea_call) and any(x[1] == 0x553c for x in lea_call))
chk("CTRL disp 0x5f5f5f == 0", len(ctrl_hits) == 0, str(ctrl_hits))

# ---------------- positive control ----------------
P("\n=== POSITIVE CONTROL: 0x6cfe30..0x6cfe90 ===")
pc = dis(0x6cfe30, 0x70)
dump(pc)
pcmap = {a: (m, o) for a, _, m, o in pc}
for name, addr, mnem, needle in [
    ("vtable write 0x7e1fbc", 0x6cfe3c, "mov", "0x7e1fbc"),
    ("call 0x4a2350",         0x6cfe42, "call", "0x4a2350"),
    ("vtable write 0x7edfac", 0x6cfe6e, "mov", "0x7edfac"),
]:
    got = pcmap.get(addr)
    chk(name, got is not None and got[0] == mnem and needle in got[1], str(got))

# ---------------- T5 conclusion ----------------
P("\n=== T5 conclusion ===")
P("+0x5518 : REAL SUBOBJECT (vptr-bearing embedded object).")
P("  * 0x6cfe30 lea edi,[esi+0x5518]; 0x6cfe3c mov [edi],0x7e1fbc (ctor vtable);")
P("    0x6cfe6e mov [edi],0x7edfac (final vtable, 32 slots) -- a POD dword never receives vtables.")
P("  * 0x6cfe27 saves this in [esp+0x10]; 0x6d022a reloads it into esi; 0x6d0233-0x6d0241")
P("    computes ecx = (this!=0)?(this+0x5518):0 via neg/sbb/and and passes it on --")
P("    explicit this-adjustment at offset 0x5518 (callee 0x637060 is a global-store leaf).")
P("  => Both discriminators in the dispatch card are satisfied.")
P("+0x551c : REAL 0x10-byte MEMBER SUBOBJECT, not a scalar field.")
P("  * Only 3 references in all of .text, all `lea ecx,[reg+0x551c]`; zero scalar reads/writes (T4).")
P("  * 0x6cfe36 lea ecx,[esi+0x551c] -> call 0x4a2350 (leaf zero-init) with the vtable write")
P("    at 0x6cfe3c in between; 0x6d0997 -> call 0x4a2600 and 0x6d0bbe -> call 0x4a2370 (T3).")
P("+0x552c : FIRST INDEPENDENT PLAIN FIELD after the subobject region.")
P("  * Subobject region = 0x5518 vptr (4B) + 0x551c..0x552b member (0x10B);")
P("    +0x552c is written directly from global [0xa8ed84] at 0x6cfe4e, with no lea+call ctor")
P("    (T3 count for 0x552c = 0) and no vtable.")
P("+0x5520 : lies inside the 0x551c member (its 2nd dword); 0x6d0382 mov [ebp+0x5520],0")
P("  is a clear-to-zero flag write at function exit, with ebp = this (0x6d02b9 mov ebp,ecx).")

P("\n=== SELF-TEST SUMMARY ===")
for name, ok in checks:
    P("  %-38s %s" % (name, "PASS" if ok else "FAIL"))
allok = all(ok for _, ok in checks)
P("ALL=%s (%d/%d)" % ("PASS" if allok else "FAIL", sum(1 for _, ok in checks if ok), len(checks)))

os.makedirs(OUTDIR, exist_ok=True)
with open(TXT, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
sys.exit(0 if allok else 1)
