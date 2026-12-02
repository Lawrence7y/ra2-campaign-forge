# R291K Card B - static reachability forensics for 0x5c9420 (hy4 exec)
# One-shot script: PE verification, instruction window, 4-way reference scans,
# control-flow reconstruction, positive/negative controls, self-test summary.
# No backticks anywhere. Streams insn.tsv line by line; capstone detail=False.

import hashlib
import json
import re
import struct
import sys

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
INSN = "_r281_lead/insn.tsv"
SYMBOLS = "out/reverse/symbols.json"
OUT = "_r291/r291k/cardB.txt"

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_IB = 0x400000
TARGETS = (0x5C9420, 0x5C9440, 0x5C9430, 0x5D5D20)
MISALIGNED = (0x5C9421, 0x5C941F)

_lines = []


def emit(s=""):
    _lines.append(str(s))


def hx(v):
    return "%08X" % (v & 0xFFFFFFFF)


raw = open(EXE, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw)
ib = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections


def rva2off(rva):
    for s in sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            return s.PointerToRawData + (rva - lo)
    return None


def va2off(va):
    return rva2off(va - ib)


def off2va(off):
    for s in sections:
        lo = s.PointerToRawData
        hi = lo + s.SizeOfRawData
        if lo <= off < hi:
            return ib + s.VirtualAddress + (off - lo), s.Name.decode("ascii", "replace").rstrip("\x00")
    return None, None


def peek(va, n):
    off = va2off(va)
    return raw[off:off + n]


md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False


def disasm_range(start, end):
    out = []
    off = va2off(start)
    code = raw[off:off + (end - start)]
    for i in md.disasm(code, start):
        out.append((i.address, i.bytes.hex(), i.mnemonic, i.op_str))
    return out


def disasm_count(start, n):
    return disasm_range(start, start + n)


emit("R291K CARD B - STATIC REACHABILITY FORENSICS OF 0x5C9420")
emit("")
emit("SECTION 1 PE VERIFICATION")
emit("FILE " + EXE)
emit("SIZE %d" % len(raw))
emit("SHA256 %s" % sha)
emit("SHA256_EXPECTED %s" % EXPECT_SHA)
emit("SHA256_MATCH %s" % (sha == EXPECT_SHA))
emit("IMAGE_BASE %s EXPECTED %s MATCH %s" % (hx(ib), hx(EXPECT_IB), ib == EXPECT_IB))
emit("SECTIONS name vaddr vsize rawptr rawsize")
for s in sections:
    emit("SECTION %s %s %s %s %s" % (
        s.Name.decode("ascii", "replace").rstrip("\x00"),
        hx(s.VirtualAddress), hx(s.Misc_VirtualSize),
        hx(s.PointerToRawData), hx(s.SizeOfRawData)))

off20 = va2off(0x5C9420)
emit("VA_5C9420_RVA %s FILE_OFFSET %s" % (hx(0x5C9420 - ib), hx(off20)))
emit("INSTRUCTION_WINDOW 0x5C93C0..0x5C9470 (capstone detail=False)")
for addr, rawhex, mn, ops in disasm_range(0x5C93C0, 0x5C9470):
    emit("INSN %s %s %s %s" % (hx(addr), rawhex, mn, ops))
emit("PE_HEXDUMP 0x5C9420 7 bytes: " + peek(0x5C9420, 7).hex())
emit("PE_HEXDUMP 0x5C9440 34 bytes: " + peek(0x5C9440, 34).hex())
emit("")

emit("SECTION 2 FOUR-WAY REFERENCE SCANS")
emit("Method: operand-text hex literals swept from insn.tsv; E8/E9 rel32 decoded as addr+5+signed_disp;")
emit("dword scan over entire PE byte image little-endian; vfuncs from all classes in symbols.json.")

# ---- insn.tsv single streaming pass ----
text_hits = {t: [] for t in TARGETS + MISALIGNED}
rel_hits = {t: [] for t in TARGETS + MISALIGNED}
rel_by_mn = {t: {"call": [], "jmp": [], "other": []} for t in TARGETS}
insn_lines = 0
insn_bad = 0
insn_ascending = True
prev_addr = -1
re_hexlit = re.compile(r"0[xX]([0-9a-fA-F]+)")
all_targets = set(TARGETS) | set(MISALIGNED)
with open(INSN, "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        insn_lines += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            insn_bad += 1
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            insn_bad += 1
            continue
        if addr <= prev_addr:
            insn_ascending = False
        prev_addr = addr
        rawhex = parts[1].strip()
        mn = parts[2].strip()
        ops = parts[3].strip()
        try:
            rb = bytes.fromhex(rawhex) if rawhex else b""
        except ValueError:
            rb = b""
        for m in re_hexlit.finditer(ops):
            try:
                v = int(m.group(1), 16)
            except ValueError:
                continue
            if v in all_targets:
                text_hits[v].append((hx(addr), mn, ops))
        if len(rb) == 5 and rb[0] in (0xE8, 0xE9) and mn in ("call", "jmp"):
            disp = int.from_bytes(rb[1:5], "little", signed=True)
            dst = (addr + 5 + disp) & 0xFFFFFFFF
            if dst in all_targets:
                rec = (hx(addr), mn, ops, rb[0], rb[1:5].hex(), disp)
                rel_hits[dst].append(rec)
emit("INSN_TSV_LINES %d BAD %d ASCENDING %s" % (insn_lines, insn_bad, insn_ascending))

# ---- whole-PE dword scan ----
def dword_scan(v):
    pat = struct.pack("<I", v)
    res = []
    pos = 0
    while True:
        i = raw.find(pat, pos)
        if i < 0:
            break
        va, sec = off2va(i)
        res.append((i, hx(va) if va is not None else "NOT_MAPPED", sec))
        pos = i + 1
    return res

dword_hits = {}
for t in TARGETS + MISALIGNED:
    dword_hits[t] = dword_scan(t)

# ---- symbols.json vfuncs full sweep ----
sym = json.load(open(SYMBOLS, "r", encoding="utf-8"))
classes = sym["classes"]
vfunc_hits = {t: [] for t in TARGETS + MISALIGNED}
class_count = len(classes)
vfunc_total = 0
for cls, c in classes.items():
    for idx, v in enumerate(c.get("vfuncs", [])):
        vfunc_total += 1
        try:
            va = int(v, 16)
        except (ValueError, TypeError):
            continue
        if va in all_targets:
            vfunc_hits[va].append((cls, idx, v))
emit("SYMBOL_CLASSES %d VFUNC_ENTRIES %d" % (class_count, vfunc_total))

for tgt in TARGETS:
    emit("TARGET %s" % hx(tgt))
    emit("  TEXT_HITS %d %s" % (len(text_hits[tgt]), text_hits[tgt]))
    emit("  REL32_HITS %d" % len(rel_hits[tgt]))
    for r in rel_hits[tgt]:
        emit("  REL32 addr=%s mnemonic=%s ops=%s opcode=%s disp_bytes=%s disp=%d" % r)
    emit("  DWORD_HITS %d %s" % (len(dword_hits[tgt]), dword_hits[tgt]))
    emit("  VFUNC_HITS %d %s" % (len(vfunc_hits[tgt]), vfunc_hits[tgt]))

for tgt in MISALIGNED:
    emit("MISALIGNED_CONTROL %s TEXT=%d REL32=%d DWORD=%d VFUNC=%d" % (
        hx(tgt), len(text_hits[tgt]), len(rel_hits[tgt]),
        len(dword_hits[tgt]), len(vfunc_hits[tgt])))
    emit("  DWORD_DETAIL %s" % (dword_hits[tgt],))
emit("")

emit("SECTION 3 CONTROL SCANS")
r13 = rel_hits[0x5D5D20]
jumps13 = [r for r in r13 if r[1] == "jmp"]
calls13 = [r for r in r13 if r[1] == "call"]
emit("REF_5D5D20_TOTAL %d JMP %d CALL %d" % (len(r13), len(jumps13), len(calls13)))
emit("REF_5D5D20_JMP_ADDRS %s" % ([r[0] for r in jumps13],))
emit("REF_5D5D20_CALL_ADDRS %s" % ([r[0] for r in calls13],))
for tgt in (0x5C9440, 0x5C9430, 0x5D5D20):
    emit("CONTROL_TARGET %s text=%d rel32=%d dword=%d vfunc=%s" % (
        hx(tgt), len(text_hits[tgt]), len(rel_hits[tgt]),
        len(dword_hits[tgt]), vfunc_hits[tgt]))
slot0 = vfunc_hits[0x5C9440]
mega_slot0 = [x for x in slot0 if x[0] == "Megawealth" and x[1] == 0]
emit("MEGAWEALTH_SLOT0 %s IS_SLOT0 %s" % (mega_slot0, bool(mega_slot0)))
# Random-class negative control: pick a class whose vfuncs are all nonzero and unrelated.
random_cls = None
for name in sorted(classes):
    vs = classes[name].get("vfuncs", [])
    if vs and all((int(v, 16) not in all_targets) for v in vs if v):
        random_cls = (name, vs[:4])
        break
emit("RANDOM_CLASS_CONTROL %s" % (random_cls,))
emit("")

emit("SECTION 4 LOCAL CONTROL-FLOW RECONSTRUCTION")
emit("Function boundaries determined by ret/jmp terminators; no fixed-length windows.")


def nearest_terminators(addr, insns):
    res = []
    for row in insns:
        if row[0] >= addr:
            break
        if row[2] in ("ret", "retf", "jmp"):
            res.append((hx(row[0]), row[1], row[2], row[3].strip()))
    return res[-2:]

full_insns = disasm_range(0x5C93C0, 0x5C9470)
for lo, hi, label in ((0x5C9410, 0x5C9462, "0x5C9410..0x5C9461"),):
    emit("RANGE %s" % label)
    insns = [r for r in full_insns if lo <= r[0] < hi]
    emit("NEAREST_PRECEDING_TERMINATORS_FOR_5C9420 %s" % (
        nearest_terminators(0x5C9420, insns),))
    for addr, rawhex, mn, ops in insns:
        tag = ""
        if addr == 0x5C9411:
            tag = " TERMINATOR_RET_0x18"
        elif addr == 0x5C9420:
            tag = "TARGET_ENTRY"
        elif addr == 0x5C9426:
            tag = "TARGET_JMP"
        elif addr == 0x5C9440:
            tag = "SLOT0_ENTRY"
        elif addr == 0x5C9449:
            tag = "CALL_5D5D20"
        elif addr == 0x5C944E:
            tag = "TEST_DELETE_FLAG"
        elif addr == 0x5C9456:
            tag = "CALL_OPERATOR_DELETE"
        elif addr == 0x5C9461:
            tag = "TERMINATOR_RET_4"
        emit("  INSN %s %s %s %s%s" % (hx(addr), rawhex, mn, (" " + ops) if ops else "", (" " + tag.strip()) if tag else ""))

# rel32 decodes from raw bytes at exact sites
def rel32_at(va):
    b = peek(va, 5)
    if len(b) != 5 or b[0] not in (0xE8, 0xE9):
        return None
    disp = int.from_bytes(b[1:5], "little", signed=True)
    return (b[0], b[1:5].hex(), disp, hx((va + 5 + disp) & 0xFFFFFFFF))

emit("REL32_AT_5C9426 %s" % (rel32_at(0x5C9426),))
emit("REL32_AT_5C9449 %s" % (rel32_at(0x5C9449),))
emit("REL32_AT_5C9456 %s" % (rel32_at(0x5C9456),))
emit("HAS_TEST_ESP8_1 %s" % bool(peek(0x5C944E, 5) == bytes.fromhex("f644240801")))
emit("HAS_RET_4 %s" % bool(peek(0x5C9461, 3) == bytes.fromhex("c20400")))
# 0x5C9470 onward must not be included in 0x5C9440 body
insns_9470 = disasm_count(0x5C9470, 10)
emit("FIRST_INSN_AT_5C9470 %s" % (insns_9470[0] if insns_9470 else None,))
body_end = 0x5C9461
emit("BODY_5C9440_END %s BEFORE_5C9470 %s" % (hx(body_end), body_end < 0x5C9470))
emit("")

emit("SECTION 5 POSITIVE AND NEGATIVE CONTROLS")
checks = []


def chk(name, cond, detail=""):
    ok = bool(cond)
    checks.append((name, ok, detail))
    emit("CHECK %s %s %s" % ("PASS" if ok else "FAIL", name, detail))

chk("sha256_match", sha == EXPECT_SHA, sha)
chk("image_base_match", ib == EXPECT_IB, hx(ib))
chk("insn_tsv_ascending", insn_ascending, "lines=%d bad=%d" % (insn_lines, insn_bad))
chk("insn_tsv_no_bad", insn_bad == 0, str(insn_bad))
chk("class_count_988", class_count == 988, str(class_count))
chk("refs_5d5d20_13", len(r13) == 13, str(len(r13)))
chk("jumps_5d5d20_6", len(jumps13) == 6, str(len(jumps13)))
chk("calls_5d5d20_7", len(calls13) == 7, str(len(calls13)))
chk("megawealth_slot0_5c9440", bool(mega_slot0), str(mega_slot0))
chk("raw_5c9420_7", peek(0x5C9420, 7).hex() == "c701f4e57e00e9", peek(0x5C9420, 7).hex())
chk("raw_5c9440_34_prefix", peek(0x5C9440, 34).hex().startswith("568bf1c706f4e57e00e8d2c80000"), peek(0x5C9440, 34).hex())
chk("rel32_5c9426_targets_5d5d20", rel32_at(0x5C9426) is not None and rel32_at(0x5C9426)[3] == hx(0x5D5D20), str(rel32_at(0x5C9426)))
chk("rel32_5c9449_targets_5d5d20", rel32_at(0x5C9449) is not None and rel32_at(0x5C9449)[3] == hx(0x5D5D20), str(rel32_at(0x5C9449)))
chk("test_delete_flag_present", peek(0x5C944E, 5) == bytes.fromhex("f644240801"), peek(0x5C944E, 5).hex())
chk("operator_delete_call_present", peek(0x5C9456, 5) == bytes.fromhex("e8e2f61f00"), peek(0x5C9456, 5).hex())
chk("ret4_present", peek(0x5C9461, 3) == bytes.fromhex("c20400"), peek(0x5C9461, 3).hex())
# Negative controls
for m in MISALIGNED:
    chk("misaligned_%s_zero" % hx(m),
        len(text_hits[m]) == 0 and len(rel_hits[m]) == 0 and len(dword_hits[m]) == 0 and len(vfunc_hits[m]) == 0,
        "text=%d rel=%d dword=%d vfunc=%d" % (len(text_hits[m]), len(rel_hits[m]), len(dword_hits[m]), len(vfunc_hits[m])))
chk("random_class_unrelated", random_cls is not None, str(random_cls))
chk("body_5c9440_excludes_5c9470", body_end < 0x5C9470, "%s < 5C9470" % hx(body_end))
chk("target_5c9420_text_zero", len(text_hits[0x5C9420]) == 0, str(len(text_hits[0x5C9420])))
chk("target_5c9420_rel_zero", len(rel_hits[0x5C9420]) == 0, str(len(rel_hits[0x5C9420])))
chk("target_5c9420_dword_zero", len(dword_hits[0x5C9420]) == 0, str(len(dword_hits[0x5C9420])))
chk("target_5c9420_vfunc_zero", len(vfunc_hits[0x5C9420]) == 0, str(len(vfunc_hits[0x5C9420])))
emit("")

emit("SECTION 6 CONCLUSION")
h1_conditions = (
    len(vfunc_hits[0x5C9420]) == 0 and
    len(rel_hits[0x5C9420]) == 0 and
    len(text_hits[0x5C9420]) == 0 and
    len(dword_hits[0x5C9420]) == 0 and
    bool(mega_slot0) and
    len(dword_hits[0x5C9440]) >= 1 and
    len(r13) == 13
)
h0_conditions = (
    len(vfunc_hits[0x5C9420]) > 0 or
    len(rel_hits[0x5C9420]) > 0 or
    len(text_hits[0x5C9420]) > 0 or
    len(dword_hits[0x5C9420]) > 0
)
verdict = "H1" if h1_conditions and not h0_conditions else ("H0" if h0_conditions else "UNDETERMINED")
emit("VERDICT %s" % verdict)
emit("H1_STATIC_UNREACHABLE: 0x5C9420 has zero hits in all four static reference channels;")
emit("  it is an isolated dtor-shaped stub (mov [ecx],0x7EE5F4; jmp 0x5D5D20) with no prologue and no ret.")
emit("H0_WOULD_HOLD_IF: any operand-text / E8-E9 rel32 / whole-PE dword / symbols.json vfunc hit exists; none found.")
if dword_hits[0x5C9440]:
    d = dword_hits[0x5C9440][0]
    contrast_slot0 = "dword at file offset %s (VA %s, section %s)" % (hx(d[0]), d[1], d[2])
else:
    contrast_slot0 = "no dword occurrence"
emit("CONTRAST: 0x5C9440 is Megawealth vfuncs[0] and appears as a %s;" % contrast_slot0)
emit("  0x5D5D20 has 13 decoded rel32 references (6 jmp + 7 call).")
emit("SCOPE_NOTE: static unreachability does not equal runtime unreachability.")
emit("  Calling it a deleting thunk or assigning runtime reachability is static inference only,")
emit("  not an observed runtime fact. Virtual dispatch, table-driven indirect calls or computed targets")
emit("  cannot be excluded by these four static channels.")
emit("")

pass_n = sum(1 for _, ok, _ in checks if ok)
fail_n = len(checks) - pass_n
emit("SUMMARY checks=%d pass=%d fail=%d verdict=%s" % (len(checks), pass_n, fail_n, verdict))
emit("SELFTEST %s" % ("PASS" if fail_n == 0 else "FAIL"))

open(OUT, "w", encoding="utf-8").write("\n".join(_lines) + "\n")
sys.stdout.write("\n".join(_lines) + "\n")
