#!/usr/bin/env python3
import hashlib
import os
import re
import struct
from collections import deque

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_EAX, X86_REG_ESP

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT_DIR = "/home/t628/projects/ra2-campaign-forge/_r317/auditC"
RESULT_PATH = os.path.join(OUT_DIR, "RESULT.txt")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

EXPECT_IMAGEBASE = 0x400000
EXPECT_TEXT_MAP_VA = 0x401000
EXPECT_TEXT_RAW = 0x1000
EXPECT_TEXT_VSIZE = 0x3DF38D

HELPER = 0x7CFE1C
INIT = 0x7CFECD
CALLER = 0x7CFB13
SETTER = 0x7D06BE
THUNK = 0x7D06E8
HEAP_HANDLE = 0xB78B9C
SIZE_GLOBAL = 0x87C584
SLOT = 0xB782C8

EXPECT_IMPORTS = {
    0x7E1278: ("KERNEL32.dll", "HeapAlloc"),
    0x7E127C: ("KERNEL32.dll", "HeapFree"),
    0x7E12A4: ("KERNEL32.dll", "HeapReAlloc"),
    0x7E1294: ("KERNEL32.dll", "VirtualAlloc"),
}

EXPECT_CALLERS = {
    HELPER: [0x7CFBDF],
    INIT: [0x7CFBEE],
    SETTER: [],
    THUNK: [0x7C9461, 0x7D1063, 0x7D33DF],
}

FAKE_NEGATIVES = [0x87C585, 0x7E1279, 0xB78B9D, 0x7D06BF, 0xB782C9, 0x7D06E9]

MATERIAL_MNEMONICS = ("lea", "mov", "movzx", "movsx")
REG_RE = re.compile(r"\b(eax|ebx|ecx|edx|esi|edi|ebp|esp)\b")
HEX_TOKEN_RE = {
    v: re.compile(r"(?<![0-9a-f])0x%x(?![0-9a-f])" % v)
    for v in (SETTER, THUNK)
}
CALL_HEX_RE = re.compile(r"0x[0-9a-f]+")

OUT_LINES = []
GROUP_OK = {"CTRL": [], "C1": [], "C2": []}


def emit(line):
    print(line)
    OUT_LINES.append(line)


def report(group, name, ok, detail=""):
    status = "PASS" if ok else "FAIL"
    line = "%s [%s] %s" % (status, group, name)
    if detail:
        line += " :: " + detail
    emit(line)
    GROUP_OK[group].append(bool(ok))
    return bool(ok)


def fmt_list(values):
    if not values:
        return "[]"
    return "[" + ", ".join("0x%x" % v for v in values) + "]"


def count_u32(buf, value):
    pat = struct.pack("<I", value)
    n = 0
    off = 0
    while True:
        k = buf.find(pat, off)
        if k < 0:
            return n
        n += 1
        off = k + 1


def u32_hits(buf, value):
    pat = struct.pack("<I", value)
    hits = []
    off = 0
    while True:
        k = buf.find(pat, off)
        if k < 0:
            return hits
        hits.append(k)
        off = k + 1


def operand_tokens(instructions):
    out = []
    for ins in instructions:
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                out.append((ins.address, "imm", op.imm))
            elif op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                out.append((ins.address, "disp", op.mem.disp))
    return out


def token_count(toks, value):
    return sum(1 for _addr, _kind, val in toks if val == value)


def token_hits(toks, value):
    return [(addr, kind) for addr, kind, val in toks if val == value]


def verdict(group):
    return "PASS" if GROUP_OK[group] and all(GROUP_OK[group]) else "FAIL"


blob = open(EXE, "rb").read()
sha = hashlib.sha256(blob).hexdigest()
report("CTRL", "file sha256", sha == EXPECT_SHA, "got %s expected %s" % (sha, EXPECT_SHA))

pe = pefile.PE(EXE, fast_load=False)
imagebase = pe.OPTIONAL_HEADER.ImageBase
report("CTRL", "pefile fast_load=False imagebase", imagebase == EXPECT_IMAGEBASE,
       "got 0x%x expected 0x%x" % (imagebase, EXPECT_IMAGEBASE))

sections = [s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"]
if len(sections) != 1:
    report("CTRL", "single .text section", False, "found %d" % len(sections))
    for group in ("CTRL", "C1", "C2"):
        emit("FINAL %s: FAIL" % group)
    emit("OVERALL: FAIL")
    open(RESULT_PATH, "w").write("\n".join(OUT_LINES) + "\n")
    raise SystemExit(1)

text = sections[0]
map_va = imagebase + text.VirtualAddress
report("CTRL", ".text mapped VA", map_va == EXPECT_TEXT_MAP_VA,
       "got 0x%x expected 0x%x" % (map_va, EXPECT_TEXT_MAP_VA))
report("CTRL", ".text raw pointer", text.PointerToRawData == EXPECT_TEXT_RAW,
       "got 0x%x expected 0x%x" % (text.PointerToRawData, EXPECT_TEXT_RAW))
report("CTRL", ".text virtual size", text.Misc_VirtualSize == EXPECT_TEXT_VSIZE,
       "got 0x%x expected 0x%x" % (text.Misc_VirtualSize, EXPECT_TEXT_VSIZE))

if text.PointerToRawData + text.Misc_VirtualSize > len(blob):
    report("CTRL", ".text within file", False, "section extends past EOF")
    for group in ("CTRL", "C1", "C2"):
        emit("FINAL %s: FAIL" % group)
    emit("OVERALL: FAIL")
    open(RESULT_PATH, "w").write("\n".join(OUT_LINES) + "\n")
    raise SystemExit(1)

base = map_va
code = blob[text.PointerToRawData:text.PointerToRawData + text.Misc_VirtualSize]

import_map = {}
for dll_entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = dll_entry.dll.decode(errors="replace")
    for imp in dll_entry.imports:
        sym = imp.name.decode(errors="replace") if imp.name else "ordinal_%d" % imp.ordinal
        import_map.setdefault(imp.address, []).append((dll, sym))
for va, expected in sorted(EXPECT_IMPORTS.items()):
    got = import_map.get(va, [])
    report("CTRL", "import 0x%x" % va, expected in got,
           "got %s expected %s!%s" % (got, expected[0], expected[1]))

md_wide = Cs(CS_ARCH_X86, CS_MODE_32)
md_wide.detail = False
md_body = Cs(CS_ARCH_X86, CS_MODE_32)
md_body.detail = True
report("CTRL", "wide scanner detail disabled", getattr(md_wide, "detail", None) is False,
       "detail=%r" % getattr(md_wide, "detail", None))
report("CTRL", "body scanner detail enabled", getattr(md_body, "detail", None) is True,
       "detail=%r" % getattr(md_body, "detail", None))


def get_body(start, max_bytes=1024):
    off = start - base
    if off < 0 or off >= len(code):
        return []
    out = []
    for ins in md_body.disasm(code[off:off + max_bytes], start):
        out.append(ins)
        if ins.mnemonic == "ret" or ins.mnemonic.startswith("ret"):
            break
    return out


body_starts = [HELPER, INIT, SETTER, THUNK, CALLER]
bodies = {}
for start in body_starts:
    bodies[start] = get_body(start, 2048 if start == CALLER else 1024)

body_bytes = {}
tokens = {}
for start, insns in bodies.items():
    body_bytes[start] = b"".join(ins.bytes for ins in insns)
    tokens[start] = operand_tokens(insns)


def check_body(group, label, start, exp_count, exp_size, exp_ret_addr):
    insns = bodies[start]
    got_count = len(insns)
    got_size = len(body_bytes[start])
    got_ret = insns[-1].address if insns else None
    got_mnem = insns[-1].mnemonic if insns else "none"
    got_bytes = insns[-1].bytes.hex() if insns else ""
    ok = (got_count == exp_count and got_size == exp_size and
          got_ret == exp_ret_addr and got_mnem == "ret" and got_bytes == "c3")
    report(group, label, ok,
           "instr=%d size=%d last=0x%s %s %s expected instr=%d size=%d last=0x%x ret c3" %
           (got_count, got_size,
            ("%x" % got_ret) if got_ret is not None else "none",
            got_mnem, got_bytes, exp_count, exp_size, exp_ret_addr))


check_body("C1", "helper body extents", HELPER, 53, 177, 0x7CFECC)
check_body("C1", "initializer body extents", INIT, 85, 251, 0x7CFFC7)
check_body("C1", "caller 0x7cfb13 body extents", CALLER, 275, 777, 0x7CFE1B)
check_body("C2", "setter body extents", SETTER, 13, 36, 0x7D06E1)
check_body("C2", "thunk body extents", THUNK, 11, 24, 0x7D06FF)

iat_all = sorted(EXPECT_IMPORTS)
for va in iat_all:
    sym = EXPECT_IMPORTS[va][1]
    tc = token_count(tokens[HELPER], va)
    rc = count_u32(body_bytes[HELPER], va)
    report("C1", "helper IAT %s token" % sym, tc == 1,
           "token=%d at %s raw=%d" % (tc, fmt_list([a for a, _k in token_hits(tokens[HELPER], va)]), rc))
    report("C1", "helper IAT %s raw" % sym, rc == 1, "raw=%d" % rc)

for va in iat_all:
    sym = EXPECT_IMPORTS[va][1]
    exp = 1 if va == 0x7E1294 else 0
    tc = token_count(tokens[INIT], va)
    rc = count_u32(body_bytes[INIT], va)
    report("C1", "initializer IAT %s token" % sym, tc == exp,
           "token=%d at %s expected=%d raw=%d" %
           (tc, fmt_list([a for a, _k in token_hits(tokens[INIT], va)]), exp, rc))
    report("C1", "initializer IAT %s raw" % sym, rc == exp, "raw=%d expected=%d" % (rc, exp))

for label, start, exp_heap in (("helper", HELPER, 3), ("initializer", INIT, 0)):
    htc = token_count(tokens[start], HEAP_HANDLE)
    hrc = count_u32(body_bytes[start], HEAP_HANDLE)
    stc = token_count(tokens[start], SIZE_GLOBAL)
    src = count_u32(body_bytes[start], SIZE_GLOBAL)
    report("C1", "%s heap handle token" % label, htc == exp_heap,
           "token=%d hits=%s expected=%d" %
           (htc, fmt_list([a for a, _k in token_hits(tokens[start], HEAP_HANDLE)]), exp_heap))
    report("C1", "%s heap handle raw" % label, hrc == exp_heap, "raw=%d expected=%d" % (hrc, exp_heap))
    report("C1", "%s size global token" % label, stc == 0,
           "token=%d hits=%s expected=0" % (stc, fmt_list([a for a, _k in token_hits(tokens[start], SIZE_GLOBAL)])))
    report("C1", "%s size global raw" % label, src == 0, "raw=%d expected=0" % src)

for fake in FAKE_NEGATIVES:
    body_list = [HELPER, INIT, SETTER, THUNK]
    t_total = sum(token_count(tokens[s], fake) for s in body_list)
    r_total = sum(count_u32(body_bytes[s], fake) for s in body_list)
    report("CTRL", "fake negative 0x%x in bodies" % fake, t_total == 0 and r_total == 0,
           "token_total=%d raw_total=%d expected=0/0" % (t_total, r_total))

raw_e8 = {t: [] for t in EXPECT_CALLERS}
for i in range(0, len(code) - 4):
    if code[i] != 0xE8:
        continue
    disp = struct.unpack_from("<i", code, i + 1)[0]
    target = base + i + 5 + disp
    if target in raw_e8:
        raw_e8[target].append(base + i)

dis_e8 = {t: [] for t in EXPECT_CALLERS}
tok_xref = {SETTER: [], THUNK: []}
mat_any = {SETTER: [], THUNK: []}
mat_before = {SETTER: [], THUNK: []}
window = deque(maxlen=8)
wide_rows = 0
wide_off = 0
while wide_off < len(code):
    progressed = False
    for addr, _size, mnem, opstr in md_wide.disasm_lite(code[wide_off:], base + wide_off):
        progressed = True
        wide_rows += 1
        stripped = opstr.strip()
        if mnem == "call" and CALL_HEX_RE.fullmatch(stripped):
            target = int(stripped, 16)
            if target in dis_e8:
                dis_e8[target].append(addr)
            for v in (SETTER, THUNK):
                if HEX_TOKEN_RE[v].search(opstr):
                    for wa, wm, wo in window:
                        if (wm in MATERIAL_MNEMONICS and
                                HEX_TOKEN_RE[v].search(wo) and
                                REG_RE.search(wo)):
                            mat_before[v].append((addr, wa, wm, wo))
        for v in (SETTER, THUNK):
            if HEX_TOKEN_RE[v].search(opstr):
                tok_xref[v].append((addr, mnem, opstr))
                if mnem in MATERIAL_MNEMONICS and REG_RE.search(opstr):
                    mat_any[v].append((addr, mnem, opstr))
        window.append((addr, mnem, opstr))
        wide_off = addr + _size - base
    if not progressed:
        wide_off += 1

report("CTRL", "wide disasm_lite scan completed", wide_rows > 1000000,
       "rows=%d detail=%r" % (wide_rows, getattr(md_wide, "detail", None)))

for v in (SETTER, THUNK):
    rc = count_u32(code, v)
    report("CTRL", "whole .text raw address 0x%x" % v, rc == 0,
           "raw=%d hits=%s expected=0" % (rc, fmt_list([base + k for k in u32_hits(code, v)])))

for target, expected in EXPECT_CALLERS.items():
    label = {HELPER: "helper", INIT: "initializer", SETTER: "setter", THUNK: "thunk"}[target]
    raw_got = raw_e8[target]
    dis_got = dis_e8[target]
    report("C1" if target in (HELPER, INIT) else "C2", "%s raw E8 callers" % label,
           raw_got == expected,
           "got %s expected %s" % (fmt_list(raw_got), fmt_list(expected)))
    report("C1" if target in (HELPER, INIT) else "C2", "%s decoded E8 callers" % label,
           dis_got == expected,
           "got %s expected %s" % (fmt_list(dis_got), fmt_list(expected)))

caller_range_hits = [a for a in dis_e8[HELPER] + dis_e8[INIT] if CALLER <= a <= 0x7CFE1B]
report("C1", "helper and initializer calls originate in 0x7cfb13 body",
       len(caller_range_hits) == 2 and sorted(caller_range_hits) == [0x7CFBDF, 0x7CFBEE],
       "got %s" % fmt_list(sorted(caller_range_hits)))

report("C2", "setter operand-token xrefs in .text", len(tok_xref[SETTER]) == 0,
       "count=%d hits=%s" % (len(tok_xref[SETTER]), [(hex(a), m, o) for a, m, o in tok_xref[SETTER]]))
report("C2", "thunk operand-token xrefs in .text",
       [a for a, _m, _o in tok_xref[THUNK]] == EXPECT_CALLERS[THUNK],
       "count=%d hits=%s expected=%s" %
       (len(tok_xref[THUNK]), [(hex(a), m, o) for a, m, o in tok_xref[THUNK]], fmt_list(EXPECT_CALLERS[THUNK])))

for v, label in ((SETTER, "setter"), (THUNK, "thunk")):
    report("C2", "%s lea or register materialization anywhere" % label,
           len(mat_any[v]) == 0, "count=%d hits=%s" % (len(mat_any[v]), mat_any[v][:10]))
    report("C2", "%s lea or register materialization before calls" % label,
           len(mat_before[v]) == 0, "count=%d hits=%s" % (len(mat_before[v]), mat_before[v][:10]))

load_idx = None
store_idx = None
for idx, ins in enumerate(bodies[SETTER]):
    if ins.mnemonic != "mov" or len(ins.operands) != 2:
        continue
    dst, src = ins.operands[0], ins.operands[1]
    if (dst.type == X86_OP_REG and dst.reg == X86_REG_EAX and
            src.type == X86_OP_MEM and src.mem.base == X86_REG_ESP and
            src.mem.index == 0 and src.mem.disp == 0xC):
        load_idx = idx
    if (src.type == X86_OP_REG and src.reg == X86_REG_EAX and
            dst.type == X86_OP_MEM and dst.mem.base == 0 and dst.mem.index == 0 and
            dst.mem.disp == SLOT):
        store_idx = idx
report("C2", "setter stores caller stack arg into 0xb782c8",
       load_idx is not None and store_idx is not None and load_idx < store_idx,
       "load_idx=%s store_idx=%s" % (load_idx, store_idx))

slot_tok = token_count(tokens[SETTER], SLOT)
slot_raw = count_u32(body_bytes[SETTER], SLOT)
report("C2", "setter slot 0xb782c8 token count", slot_tok == 2,
       "token=%d hits=%s expected=2" % (slot_tok, fmt_list([a for a, _k in token_hits(tokens[SETTER], SLOT)])))
report("C2", "setter slot 0xb782c8 raw count", slot_raw == 2, "raw=%d expected=2" % slot_raw)

thunk_tok = token_count(tokens[SETTER], THUNK)
thunk_raw = count_u32(body_bytes[SETTER], THUNK)
report("C2", "setter thunk address immediate token", thunk_tok == 0,
       "token=%d hits=%s expected=0" % (thunk_tok, fmt_list([a for a, _k in token_hits(tokens[SETTER], THUNK)])))
report("C2", "setter thunk address raw dword", thunk_raw == 0, "raw=%d expected=0" % thunk_raw)

emit("FINAL CONTROLS: %s" % verdict("CTRL"))
emit("FINAL C1: %s" % verdict("C1"))
emit("FINAL C2: %s" % verdict("C2"))
overall = "PASS" if all(verdict(g) == "PASS" for g in ("CTRL", "C1", "C2")) else "FAIL"
emit("OVERALL: %s" % overall)

os.makedirs(OUT_DIR, exist_ok=True)
with open(RESULT_PATH, "w") as f:
    f.write("\n".join(OUT_LINES) + "\n")
