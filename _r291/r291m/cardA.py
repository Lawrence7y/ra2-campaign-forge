#!/usr/bin/env python3
# R291M Card A, task 1160. Static-only reverse engineering report.
import bisect
import hashlib
import json
import os
import re
import sys
from collections import namedtuple

TASK = 1160
ROUNDS_USED = 31
IMAGE_BASE = 0x400000
EXPECTED_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
DTOR = 0x5d5d20
OPDELETE = 0x7c8b3d
FUNC_LO = 0x5c163f
FUNC_HI = 0x5c17a2
TARGET_SITE = 0x5c179a
WRONG_SITES = (0x5c179b, 0x5c1799)
CONST_TARGETS = (0x7ee390, 0x7ee3b0, 0x7e4db8)
SENS_VA = 0x7ee5f4

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PE_PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
TSV_PATH = os.path.join(ROOT, "_r281_lead", "insn.tsv")
SYM_PATH = os.path.join(ROOT, "out", "reverse", "symbols.json")
OUT_PATH = os.path.join(HERE, "cardA.txt")

Row = namedtuple("Row", "addr raw mnem op")
hx = lambda x: format(x, "06x")
imm_re = re.compile(r"^0x([0-9a-fA-F]+)$", re.I)
def parse_imm(op):
    m = imm_re.match(op.strip())
    return int(m.group(1), 16) if m else None

# immediate extraction helper above
mov_imm_re = re.compile(r"^mov\s+dword ptr \[[^\]]+\],\s*0x([0-9a-fA-F]+)$", re.I)
zero_re = re.compile(r"^mov\s+(?:byte|dword) ptr \[[^\]]+\],\s*(?:bl|ebx|0)$", re.I)
test_re = re.compile(r"^byte ptr \[esp \+ 8\], 1$", re.I)

def fmt(r):
    return "%s\t%s\t%s\t%s" % (hx(r.addr), r.raw, r.mnem, r.op)

def imm(op):
    return parse_imm(op)

def vinstall(r):
    m = mov_imm_re.match(r.op.strip())
    return int(m.group(1), 16) if m else None

# install parser corrected

# Ensure plain immediate parser is not shadowed by comprehensions.

def is_zero_write(r):
    return bool(zero_re.match(r.op.strip()))

def is_test_esp8(r):
    return r.mnem == "test" and bool(test_re.match(re.sub(r"\s+", " ", r.op.strip())))

def is_opdelete(r):
    return r.mnem == "call" and imm(r.op) == OPDELETE

def op_imms(op):
    return [parse_imm("0x" + h) for h in re.findall(r"0x([0-9a-fA-F]+)", op)]

def is_transfer(r):
    return r.mnem in ("call", "jmp") and imm(r.op) == DTOR

def is_jump(r):
    return r.mnem.startswith("j") and imm(r.op) is not None

pe_bytes = open(PE_PATH, "rb").read()
pe_sha = hashlib.sha256(pe_bytes).hexdigest()

rows = []
with open(TSV_PATH, "rb") as fh:
    fh.readline()
    for line in fh:
        parts = line.decode("ascii", "replace").rstrip("\n").split("\t")
        if len(parts) >= 3:
            rows.append(Row(int(parts[0], 16), parts[1], parts[2], parts[3] if len(parts) > 3 else ""))
addrs = [r.addr for r in rows]
ascending = all(rows[i].addr < rows[i + 1].addr for i in range(len(rows) - 1))
assert ascending, "insn.tsv rows are not ascending"

def index_of(va):
    i = bisect.bisect_left(addrs, va)
    return i if i < len(rows) and rows[i].addr == va else None

def slice_addr(lo, hi):
    return rows[bisect.bisect_left(addrs, lo):bisect.bisect_right(addrs, hi)]

def func_bounds(va):
    i = index_of(va)
    if i is None:
        i = bisect.bisect_left(addrs, va)
    j = i
    while j > 0 and rows[j].mnem != "ret":
        j -= 1
    start = rows[j + 1].addr if j + 1 <= i else rows[j].addr
    k = i
    while k < len(rows) and rows[k].mnem != "ret":
        k += 1
    return start, rows[k].addr

def backward_jumps(lo, hi):
    return [r for r in slice_addr(lo, hi) if is_jump(r) and imm(r.op) < r.addr]

sym = json.load(open(SYM_PATH, "r", encoding="ascii"))
class_by_vtable = {}
for cname, rec in sym["classes"].items():
    if rec.get("vtable_va"):
        class_by_vtable[int(rec["vtable_va"], 16)] = cname

def class_of(va):
    return class_by_vtable.get(va, "UNKNOWN")

try:
    import pefile
    pe = pefile.PE(PE_PATH, fast_load=True)
    def va_to_offset(va):
        for sec in pe.sections:
            base = IMAGE_BASE + sec.VirtualAddress
            size = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if base <= va < base + size:
                return sec.PointerToRawData + (va - base)
        return None
except Exception:
    def va_to_offset(va):
        return None

out = []
def emit(s=""):
    out.append(s)

emit("R291M CARD A - task 1160 - static decision")
emit("PE_SHA256 " + pe_sha)
emit("INSN_TSV_ROWS " + str(len(rows)))
emit("INSN_TSV_ASCENDING " + ("YES" if ascending else "NO"))
emit("IMAGE_BASE " + hex(IMAGE_BASE))

emit()
emit("=== VTABLE SYMBOL MAPPINGS ===")
for va in CONST_TARGETS + (SENS_VA, 0x7ee27c, 0x7eed60, 0x7eee54):
    emit("VTABLE 0x%08x CLASS %s" % (va, class_of(va)))

emit()
emit("=== TARGET CONSTANT OCCURRENCES AND MEMORY INSTALLS ===")
installs = {}
for va in CONST_TARGETS:
    occ = [r for r in rows if va in op_imms(r.op)]
    ins = [r for r in occ if vinstall(r) == va]
    installs[va] = ins
    emit("CONST 0x%08x OCCURRENCES %d MEMORY_INSTALLS %d CLASS %s" % (va, len(occ), len(ins), class_of(va)))
    for r in occ:
        emit("  %s %s CLASS %s" % ("INSTALL" if vinstall(r) == va else "NONINSTALL", fmt(r), class_of(va)))

emit()
emit("=== NEXT 16 BYTES AFTER EACH MEMORY INSTALL ===")
for va in CONST_TARGETS:
    for r in installs[va]:
        i = index_of(r.addr)
        end = r.addr + len(r.raw) // 2
        limit = end + 16
        win = []
        j = i + 1
        while j < len(rows) and rows[j].addr < limit:
            win.append(rows[j])
            j += 1
        found = [z for z in win if z.mnem == "call" and imm(z.op) == DTOR]
        emit("INSTALL 0x%08x AT %s END %s LIMIT %s CALL_5D5D20_WITHIN_16_AFTER_INSTALL %s" % (
            va, hx(r.addr), hx(end), hx(limit), "YES" if found else "NO"))
        for z in win:
            emit("  " + fmt(z))

emit()
emit("=== 0x7EE390 MEMORY INSTALL CONTEXT +/-30 INSTRUCTIONS ===")
for r in installs[0x7ee390]:
    i = index_of(r.addr)
    emit("--- CENTER %s ---" % fmt(r))
    for z in rows[max(0, i - 30):min(len(rows), i + 31)]:
        emit("  " + fmt(z))

emit()
emit("=== TARGET FUNCTION BODY 0x5c163f..0x5c17a2 ===")
target_body = slice_addr(FUNC_LO, FUNC_HI)
for r in target_body:
    emit(fmt(r))
back_target = backward_jumps(FUNC_LO, FUNC_HI)
emit("TARGET_BODY_INSN_COUNT %d" % len(target_body))
emit("TARGET_BACKWARD_SHORT_NEAR_JMP_COUNT %d" % len(back_target))
for r in back_target:
    emit("  BACKWARD_JMP " + fmt(r))
od_target = [r for r in target_body if is_opdelete(r)]
vin_target = [r for r in target_body if vinstall(r) is not None]
emit("TARGET_OPERATOR_DELETE_CALLS %d %s" % (len(od_target), " ".join(hx(r.addr) for r in od_target)))
emit("TARGET_VTABLE_INSTALLS %d %s" % (len(vin_target), " ".join(
    hx(r.addr) + ":0x%08x:%s" % (vinstall(r), class_of(vinstall(r))) for r in vin_target)))
call_in_loop = any(imm(r.op) <= TARGET_SITE <= r.addr for r in back_target)
emit("TARGET_ENCLOSING_FUNCTION_CLASSIFICATION " + ("LOOP_DESTRUCTOR" if back_target and od_target else "NOT_LOOP_DESTRUCTOR"))
emit("CALL_5D5D20_INSIDE_LOOP " + ("YES" if call_in_loop else "NO"))

emit()
emit("=== CALLEE 0x5d5d20 FUNCTION ===")
dlo, dhi = func_bounds(DTOR)
dbody = slice_addr(dlo, dhi)
emit("CALLEE_BOUNDS %s-%s INSN_COUNT %d" % (hx(dlo), hx(dhi), len(dbody)))
for r in dbody:
    emit(fmt(r))
dvin = [r for r in dbody if vinstall(r) is not None]
emit("CALLEE_VTABLE_INSTALLS %s" % " ".join(
    hx(r.addr) + ":0x%08x:%s" % (vinstall(r), class_of(vinstall(r))) for r in dvin))
emit("CALLEE_BACKWARD_SHORT_NEAR_JMP_COUNT %d" % len(backward_jumps(dlo, dhi)))

emit()
emit("=== DIRECT CALL SITES TO 0x5d5d20 ===")
direct = [r for r in rows if r.mnem == "call" and imm(r.op) == DTOR]
emit("DIRECT_CALL_SITE_COUNT %d" % len(direct))
for r in direct:
    i = index_of(r.addr)
    nxt = rows[i + 1:i + 9]
    st, en = func_bounds(r.addr)
    emit("CALL_SITE %s FUNC %s-%s BACKWARD_JUMPS %d TEST_ESP8_1_NEXT8 %s OP_DELETE_NEXT8 %s" % (
        hx(r.addr), hx(st), hx(en), len(backward_jumps(st, en)),
        "YES" if any(is_test_esp8(z) for z in nxt) else "NO",
        "YES" if any(is_opdelete(z) for z in nxt) else "NO"))
    for z in nxt:
        emit("  " + fmt(z))

def literal_tail(site):
    i = index_of(site.addr)
    if i is None or i < 2:
        return False
    a, b, c = rows[i - 2], rows[i - 1], rows[i]
    return (vinstall(a) in class_by_vtable and is_zero_write(b) and
            c.addr == site.addr and imm(c.op) == DTOR)

emit()
emit("=== ALL 13 KNOWN 0x5d5d20 TRANSFER SITES AND LOOP IDIOM TALLY ===")
transfers = [r for r in rows if is_transfer(r)]
jmps = [r for r in transfers if r.mnem == "jmp"]
emit("TRANSFER_SITE_COUNT %d CALL %d JMP %d" % (len(transfers), len(direct), len(jmps)))
loop_sites = []
for r in transfers:
    st, en = func_bounds(r.addr)
    frows = slice_addr(st, en)
    bt = backward_jumps(st, en)
    vins = [z for z in frows if z.addr < r.addr and vinstall(z) in class_by_vtable]
    zeros = [z for z in frows if z.addr < r.addr and is_zero_write(z)]
    after = [z for z in zeros if vins and z.addr > vins[-1].addr]
    uses = bool(r.mnem == "call" and bt and vins and after)
    if uses:
        loop_sites.append(r)
    emit("SITE %s TYPE %s FUNC %s-%s BACKJ %d LAST_VTABLE %s ZERO_WRITES_AFTER %d LITERAL_3INSTR_TAIL %s LOOP_IDIOM %s" % (
        hx(r.addr), r.mnem, hx(st), hx(en), len(bt),
        ("0x%08x:%s" % (vinstall(vins[-1]), class_of(vinstall(vins[-1])))) if vins else "NONE",
        len(after), "YES" if literal_tail(r) else "NO", "YES" if uses else "NO"))
emit("LOOP_IDIOM_SITE_COUNT %d" % len(loop_sites))
emit("LOOP_IDIOM_SITES %s" % " ".join(hx(r.addr) for r in loop_sites))
distinct_loop_funcs = set(func_bounds(r.addr) for r in loop_sites)
emit("LOOP_IDIOM_DISTINCT_FUNCTIONS %d" % len(distinct_loop_funcs))

emit()
emit("=== CONTROLS ===")
wrong_text = {}
wrong_raw = {}
for wa in WRONG_SITES:
    wrong_text[wa] = any(r.addr == wa and r.mnem == "call" and imm(r.op) == DTOR for r in rows)
    off = va_to_offset(wa)
    raw5 = pe_bytes[off:off + 5].hex() if off is not None else ""
    wrong_raw[wa] = raw5.startswith("e8")
    emit("WRONG_OFFSET 0x%06x OPERAND_TEXT_CALL_TO_5D5D20 %s RAW5 %s STARTS_E8 %s" % (
        wa, "YES" if wrong_text[wa] else "NO", raw5, "YES" if wrong_raw[wa] else "NO"))
emit("SENSITIVITY_VTABLE 0x%08x CLASS %s" % (SENS_VA, class_of(SENS_VA)))
all_install_vas = [vinstall(r) for va in CONST_TARGETS for r in installs[va]]
emit("ALL_TARGET_MEMORY_INSTALL_CONSTANTS_KNOWN %s" % (
    "YES" if all(v in class_by_vtable for v in all_install_vas) else "NO"))

tests = []
def check(desc, cond):
    tests.append((desc, bool(cond)))

check("pe_sha256_matches", pe_sha == EXPECTED_SHA)
check("insn_tsv_row_count_1392705", len(rows) == 1392705)
check("insn_tsv_ascending", ascending)
check("class_7ee390_vector_pointer_node", class_of(0x7ee390) == "?$VectorClass@PAUNodeNameType@@")
check("class_7ee3b0_vector_pointer_coop", class_of(0x7ee3b0) == "?$VectorClass@PAVCoopCampaignClass@@")
check("class_7e4db8_vector_short", class_of(0x7e4db8) == "?$VectorClass@H")
check("sensitivity_7ee5f4_is_megawealth", class_of(SENS_VA) == "Megawealth")
check("all_three_constants_are_known_vtables", all(v in class_by_vtable for v in CONST_TARGETS))
check("all_target_memory_installs_are_known_vtables", all(v in class_by_vtable for v in all_install_vas))
check("target_site_is_call_not_jmp", any(r.addr == TARGET_SITE and r.mnem == "call" and imm(r.op) == DTOR for r in rows))
check("wrong_offset_5c179b_not_operand_text_call", not wrong_text[0x5c179b])
check("wrong_offset_5c1799_not_operand_text_call", not wrong_text[0x5c1799])
check("wrong_offset_5c179b_raw_not_e8", not wrong_raw[0x5c179b])
check("wrong_offset_5c1799_raw_not_e8", not wrong_raw[0x5c1799])
check("target_body_insn_count_127", len(target_body) == 127)
check("target_backward_jump_count_4", len(back_target) == 4)
check("target_call_not_inside_loop", not call_in_loop)
check("target_enclosing_function_is_loop_destructor", bool(back_target and od_target))
check("direct_call_site_count_7", len(direct) == 7)
check("transfer_site_count_13", len(transfers) == 13)
check("transfer_jmp_count_6", len(jmps) == 6)
check("install_7ee390_memory_count_6", len(installs[0x7ee390]) == 6)
check("install_7ee3b0_memory_count_4", len(installs[0x7ee3b0]) == 4)
check("install_7e4db8_memory_count_83", len(installs[0x7e4db8]) == 83)
check("loop_idiom_site_count_1", len(loop_sites) == 1)
check("loop_idiom_site_is_5c179a", [r.addr for r in loop_sites] == [TARGET_SITE])
check("loop_idiom_distinct_function_count_1", len(distinct_loop_funcs) == 1)
check("literal_adjacent_tail_absent_at_target", not literal_tail(rows[index_of(TARGET_SITE)]))

class390 = class_of(0x7ee390)
pointer_vector = class390.startswith("?$VectorClass@PA")
verdict = "H1_REPEATABLE_IDIOM" if len(distinct_loop_funcs) >= 2 and pointer_vector else "H0_ONE_OFF"

emit()
emit("=== SELF TESTS ===")
for n, (desc, ok) in enumerate(tests, 1):
    emit("TEST %02d %s %s" % (n, "PASS" if ok else "FAIL", desc))
all_ok = all(ok for _, ok in tests)
emit("SUMMARY tests=%d/%d direct_calls=%d transfer_sites=%d loop_idiom_sites=%d distinct_loop_functions=%d class_7ee390=%s verdict=%s" % (
    sum(1 for _, ok in tests if ok), len(tests), len(direct), len(transfers), len(loop_sites),
    len(distinct_loop_funcs), class390, verdict))
emit("TASK %d ROUNDS %d RESULT %s" % (TASK, ROUNDS_USED, verdict))

text = "\n".join(out).rstrip("\n") + "\n"
text = text.replace("\r", "").replace("'", "'")
open(OUT_PATH, "w", encoding="ascii", newline="\n").write(text)
sys.stdout.write("CARD_A_WRITTEN %s bytes=%d lines=%d tests=%d/%d verdict=%s\n" % (
    OUT_PATH, len(text.encode("ascii")), text.count("\n"),
    sum(1 for _, ok in tests if ok), len(tests), verdict))
sys.exit(0 if all_ok else 1)
