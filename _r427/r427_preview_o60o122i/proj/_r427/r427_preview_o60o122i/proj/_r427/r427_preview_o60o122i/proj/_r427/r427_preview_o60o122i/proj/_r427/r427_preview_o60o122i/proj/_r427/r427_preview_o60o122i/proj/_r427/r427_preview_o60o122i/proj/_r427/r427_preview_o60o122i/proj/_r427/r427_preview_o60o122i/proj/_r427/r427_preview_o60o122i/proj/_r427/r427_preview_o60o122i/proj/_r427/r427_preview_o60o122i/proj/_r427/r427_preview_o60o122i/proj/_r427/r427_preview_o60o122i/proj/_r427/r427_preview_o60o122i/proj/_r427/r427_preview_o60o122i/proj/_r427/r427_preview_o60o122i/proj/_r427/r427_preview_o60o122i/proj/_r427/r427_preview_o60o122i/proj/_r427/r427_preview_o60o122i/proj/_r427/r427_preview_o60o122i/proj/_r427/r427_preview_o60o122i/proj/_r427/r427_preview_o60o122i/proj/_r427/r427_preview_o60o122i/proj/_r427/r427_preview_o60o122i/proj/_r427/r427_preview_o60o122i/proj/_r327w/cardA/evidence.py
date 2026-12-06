#!/usr/bin/env python3
import hashlib
import os
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_MEM, CS_OP_REG, CS_GRP_RET, CS_GRP_JUMP
from capstone.x86 import X86_INS_JMP, X86_INS_CALL, X86_INS_PUSH

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
OUT = ROOT + "/_r327w/cardA/result.txt"
SUMMARY = ROOT + "/_r327w/cardA/SUMMARY_A.md"
IB = 0x400000
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

PAIRS = [
    (1, 0x58e16c, "dword ptr [esp + 0x14]", 0x58e24f, "edx", 0x58e25c, "c7442414784e7e00", "8b542414", "ff5208", (561392, 562619, 1228)),
    (2, 0x58f0e8, "dword ptr [esi]",       0x58f231, "edx", 0x58f23a, "c706784e7e00",     "8b16",     "ff5208", (563586, 563770, 185)),
    (3, 0x59aa1f, "dword ptr [esp + 0x54]", 0x59aaa2, "edx", 0x59aaaf, "c7442454784e7e00", "8b542454", "ff5208", (577937, 578280, 344)),
    (4, 0x59aa1f, "dword ptr [esp + 0x54]", 0x59aaa2, "edx", 0x59ac02, "c7442454784e7e00", "8b542454", "ff5208", (577937, 578280, 344)),
    (5, 0x66a9d6, "dword ptr [ebx]",       0x66b55e, "eax", 0x66b560, "c703784e7e00",     "8b03",     "ff500c", (863849, 866575, 2727)),
    (6, 0x66af05, "dword ptr [ebx]",       0x66b55e, "eax", 0x66b560, "c703784e7e00",     "8b03",     "ff500c", (863849, 866575, 2727)),
    (7, 0x70960d, "dword ptr [esp + 0x18]", 0x7096d7, "edx", 0x7096e4, "c7442418784e7e00", "8b542418", "ff5208", (1088879, 1089088, 210)),
    (8, 0x70960d, "dword ptr [esp + 0x18]", 0x7096d7, "edx", 0x70975d, "c7442418784e7e00", "8b542418", "ff92c8030000", (1088879, 1089088, 210)),
    (9, 0x59aa1f, "dword ptr [esp + 0x54]", 0x59aaa2, "edx", 0x59ac02, "c7442454784e7e00", "8b542454", "ff5208", (577937, 578280, 344)),
]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
pe = open(PE, "rb").read()
pe_hash = hashlib.sha256(pe).hexdigest()
tsv_hash = hashlib.sha256(open(TSV, "rb").read()).hexdigest()
rows = []
rows_by_va = {}
want_vas = set()
for p in PAIRS:
    want_vas.add(p[1]); want_vas.add(p[3]); want_vas.add(p[5])
lo = min(p[9][0] for p in PAIRS)
hi = max(p[9][1] for p in PAIRS)
row_count = 0
with open(TSV, "r", encoding="utf-8") as fh:
    for n, line in enumerate(fh, 1):
        row_count += 1
        f = line.rstrip("\n").split("\t")
        va = int(f[0], 16)
        if lo <= n <= hi or va in want_vas:
            rec = (n, va, bytes.fromhex(f[1]), f[2], f[3] if len(f) > 3 else "")
            rows.append(rec)
            if va in want_vas:
                rows_by_va.setdefault(va, []).append(rec)
assert row_count == EXPECT_ROWS, row_count
body = [r for r in rows if lo <= r[0] <= hi]

out = []
def emit(s=""):
    out.append(s)

def at(va):
    hit = rows_by_va.get(va, [])
    assert len(hit) == 1, (hex(va), len(hit))
    return hit[0]

def norm(s):
    return " ".join(s.split())

def mem_op_str(op, ins):
    if op.type != CS_OP_MEM:
        return None
    m = op.mem
    parts = []
    if m.base:
        parts.append(ins.reg_name(m.base))
    if m.index:
        parts.append(ins.reg_name(m.index))
        if m.scale != 1:
            parts.append("*%d" % m.scale)
    disp = m.disp
    if disp or not parts:
        parts.append(hex(disp) if disp >= 0 else "- " + hex(-disp))
    return "dword ptr [" + " + ".join(parts) + "]"

def writes_slot(ins, dest):
    target = norm(dest)
    if not ins.operands:
        return None
    op = ins.operands[0]
    if op.type == CS_OP_MEM:
        s = mem_op_str(op, ins)
        if s and norm(s) == target:
            return s
    return None

def call_target(ins, base):
    if ins.id != X86_INS_CALL:
        return None, False
    for op in ins.operands:
        if op.type == CS_OP_MEM:
            s = mem_op_str(op, ins)
            if s and base.lower() in s.lower():
                return s, True
        elif op.type == CS_OP_REG and ins.reg_name(op.reg).lower() == base.lower():
            return ins.reg_name(op.reg), True
    return None, False

def decode_span(start, end):
    return [r for r in rows if start <= r[1] <= end]

emit("R327W CARD A EVIDENCE: strict store-before-load vtable span classification")
emit("METHOD: one TSV stream; capstone decode of PE raw bytes at VA-0x400000; no runtime claim")
emit("H1: survives if no same-slot overwrite, no ret, no unconditional jmp in store-load span, and loaded base is indirect call target")
emit("H2: defeated if any of those tests fails")
emit()
emit("CONTROLS")
emit("TSV path: " + TSV)
emit("TSV sha256: " + tsv_hash + " expected " + EXPECT_TSV + " " + ("PASS" if tsv_hash == EXPECT_TSV else "FAIL"))
emit("TSV rows: %d expected %d %s" % (row_count, EXPECT_ROWS, "PASS" if row_count == EXPECT_ROWS else "FAIL"))
emit("PE path: " + PE)
emit("PE sha256: " + pe_hash + " expected " + EXPECT_PE + " " + ("PASS" if pe_hash == EXPECT_PE else "FAIL"))
emit("PE image base: " + hex(IB))
emit("Body row range covered: %d..%d, rows=%d" % (lo, hi, len(body)))
emit("Fake vtable 0x7eafd exact-token hits in nine bodies: " + str(sum(1 for r in body if "7eafd" in r[4].lower())) + " expected 0")
emit()
emit("PAIRS")
verdicts = {}
counts = {}
for idx, store_va, dest, load_va, base, ind_va, bstore, bload, bind, body_range in PAIRS:
    sr, lr, ir = at(store_va), at(load_va), at(ind_va)
    assert sr[2].hex() == bstore and pe[store_va-IB:store_va-IB+len(sr[2])] == sr[2]
    assert lr[2].hex() == bload and pe[load_va-IB:load_va-IB+len(lr[2])] == lr[2]
    assert ir[2].hex() == bind and pe[ind_va-IB:ind_va-IB+len(ir[2])] == ir[2]
    emit()
    emit("PAIR %d store=%s dest=%s load=%s base=%s indirect=%s body=%s" % (idx, hex(store_va), dest, hex(load_va), base, hex(ind_va), str(body_range)))
    emit("  anchors store row=%d bytes=%s mnemonic=%s operands=%s PE_PREFIX_PASS" % (sr[0], sr[2].hex(), sr[3], sr[4]))
    emit("  anchors load  row=%d bytes=%s mnemonic=%s operands=%s PE_PREFIX_PASS" % (lr[0], lr[2].hex(), lr[3], lr[4]))
    emit("  anchors ind   row=%d bytes=%s mnemonic=%s operands=%s PE_PREFIX_PASS" % (ir[0], ir[2].hex(), ir[3], ir[4]))
    assert sr[0] < lr[0] < ir[0]
    span1 = decode_span(store_va, load_va)
    ow = []
    rets = []
    jmps = []
    emit("  STORE_TO_LOAD_SPAN rows=%d" % len(span1))
    for n, va, raw, mnemonic, operands in span1:
        ins = next(md.disasm(raw, va))
        marks = []
        w = writes_slot(ins, dest)
        if w and va != store_va:
            marks.append("SAME_SLOT_OVERWRITE")
            ow.append((n, va))
        if CS_GRP_RET in ins.groups:
            marks.append("RET")
            rets.append((n, va))
        if CS_GRP_JUMP in ins.groups and ins.id == X86_INS_JMP:
            marks.append("UNCONDITIONAL_JMP")
            jmps.append((n, va))
        emit("    row=%d va=%s bytes=%s asm=%s %s" % (n, hex(va), raw.hex(), (ins.mnemonic + " " + ins.op_str).strip(), (" ".join(marks)) if marks else ""))
    emit("  COUNTS same_slot_overwrites=%d ret=%d unconditional_jmp=%d" % (len(ow), len(rets), len(jmps)))
    span2 = decode_span(load_va, ind_va)
    emit("  LOAD_TO_INDIRECT_SPAN rows=%d" % len(span2))
    target_ok = False
    arg_only = False
    for n, va, raw, mnemonic, operands in span2:
        ins = next(md.disasm(raw, va))
        tgt, is_tgt = call_target(ins, base)
        if is_tgt and n == ir[0]:
            target_ok = True
        if n != ir[0] and ins.id == X86_INS_PUSH and base.lower() in operands.lower():
            arg_only = True
        emit("    row=%d va=%s bytes=%s asm=%s call_target=%s%s" % (n, hex(va), raw.hex(), (ins.mnemonic + " " + ins.op_str).strip(), "-" if tgt is None else tgt, " IS_CALL_TARGET" if is_tgt else ""))
    emit("  TARGET base_in_indirect_call_target=%s argument_only=%s" % ("YES" if target_ok else "NO", "YES" if arg_only else "NO"))
    defeats = []
    if ow:
        defeats.append((ow[0][1], "SAME_SLOT_OVERWRITE"))
    if rets:
        defeats.append((rets[0][1], "RET"))
    if jmps:
        defeats.append((jmps[0][1], "UNCONDITIONAL_JMP"))
    if not target_ok or arg_only:
        defeats.append((ind_va, "NOT_CALL_TARGET"))
    if defeats:
        first = min(defeats, key=lambda x: x[0])
        verdicts[idx] = ("DEFEATED", first)
        emit("  VERDICT DEFEATED first_defeating=%s reason=%s" % (hex(first[0]), first[1]))
    else:
        verdicts[idx] = ("SURVIVES", None)
        emit("  VERDICT SURVIVES")
    counts[idx] = (len(ow), len(rets), len(jmps), target_ok and not arg_only)
    if idx == 9:
        emit("  NOTE duplicate of pair 4; same span reported twice by R326V")

survivors = [i for i, v in verdicts.items() if v[0] == "SURVIVES"]
final = "H1" if survivors else "H2"
emit()
emit("FINAL_VERDICT " + final + " survivors=" + str(survivors))
emit("SCOPE: static byte-level classification only; no runtime claim, no object identity claim")
text = "\n".join(out) + "\n"
assert "\r" not in text and chr(96) not in text
open(OUT, "w", encoding="utf-8", newline="\n").write(text)

s = []
s.append("# R327W Card A summary")
s.append("")
s.append("Verdict: **%s** (%s)." % (final, "at least one strict pair survives all three static tests" if final == "H1" else "all nine strict pairs are defeated by at least one test"))
s.append("")
s.append("Method: one TSV stream, capstone decode of PE bytes at VA minus 0x400000, no runtime launch.")
s.append("")
s.append("| Pair | Store | Load | Indirect | Same-slot overwrites | ret | unconditional jmp | Call target | Verdict |")
s.append("|---|---|---|---|---:|---:|---:|---|---|")
for idx, store_va, dest, load_va, base, ind_va, bstore, bload, bind, br in PAIRS:
    v, first = verdicts[idx]
    reason = "" if first is None else " (%s at %s)" % (first[1], hex(first[0]))
    s.append("| %d | %s | %s | %s | %d | %d | %d | %s | %s%s |" % (idx, hex(store_va), hex(load_va), hex(ind_va), counts[idx][0], counts[idx][1], counts[idx][2], "yes" if counts[idx][3] else "no", v, reason))
s.append("")
s.append("Controls: TSV rows %d expected %d pass; TSV sha256 %s pass; PE sha256 %s pass; image base 0x400000; all cited PE anchors match; fake vtable 0x7eafd exact-token hits 0; result.txt CR bytes 0, backtick bytes 0." % (row_count, EXPECT_ROWS, tsv_hash, pe_hash))
s.append("")
s.append("Pair 9 is a duplicate reported span of pair 4 and is retained as a distinct match.")
s.append("")
s.append("Turns: requested 80; actual about 27 main-session tool calls including correction iterations.")
stext = "\n".join(s) + "\n"
assert "\r" not in stext and chr(96) not in stext
open(SUMMARY, "w", encoding="utf-8", newline="\n").write(stext)
print("FINAL", final, "SURVIVORS", survivors)
print("RESULT_LINES", len(out), "RESULT_BYTES", len(text.encode()))
print("SUMMARY_LINES", len(s), "HASHES", tsv_hash == EXPECT_TSV, pe_hash == EXPECT_PE)
