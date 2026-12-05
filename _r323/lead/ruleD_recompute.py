#!/usr/bin/env python3
"""R323 lead rule-D recomputation for vptr provenance and this-call audit."""
import hashlib
import re
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_OP_IMM, CS_OP_MEM
from capstone.x86 import X86_INS_JMP, X86_INS_CALL, X86_INS_PUSH

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
TSV = ROOT / "_r281_lead/insn.tsv"
PE = ROOT / "ra2bench/gamemd.exe"
IB = 0x400000
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_ROWS = 1392706

BODIES = {
    "A": {"start": 577937, "end": 578280, "entry": 0x59a8f0, "store": 0x59aa1f,
          "expect_store": "c7442454784e7e00", "slot": "esp + 0x54", "load": 0x59aaa2},
    "B": {"start": 1088879, "end": 1089088, "entry": 0x709576, "store": 0x70960d,
          "expect_store": "c7442418784e7e00", "slot": "esp + 0x18", "load": 0x7096d7},
}
CALLS = {
    0x59aaaf: ("ff5208", 0x59aaa2, "8b542454", "esp + 0x54", "lea ecx, [esp + 0x5c]"),
    0x59ac02: ("ff5208", 0x59abf9, "8b16", "esi", "mov ecx, esi"),
    0x7096e4: ("ff5208", 0x7096d7, "8b542418", "esp + 0x18", "lea ecx, [esp + 0x20]"),
    0x70975d: ("ff92c8030000", 0x709758, "8b17", "edi", "mov ecx, edi"),
}

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
lines = []
def emit(s=""):
    lines.append(s)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def norm(s):
    return " ".join(str(s).replace("0x", "").split())

def slot_str(op, ins):
    if op.type != CS_OP_MEM:
        return None
    m = op.mem
    s = ""
    if m.base:
        s = ins.reg_name(m.base)
    if m.index:
        s += " + " + ins.reg_name(m.index)
    if m.disp:
        s += " + " + hex(m.disp)
    return s.replace("0x", "").strip()

def writes_slot(ins, slot):
    return any(op.type == CS_OP_MEM and norm(slot_str(op, ins)) == norm(slot) for op in ins.operands)

def has_literal(ins, literal):
    return any(op.type == CS_OP_IMM and op.imm == literal for op in ins.operands)  # CS_OP_IMM

tsv_hash, pe_hash = sha(TSV), sha(PE)
pe = PE.read_bytes()
emit("R323 LEAD RULE-D INDEPENDENT RECOMPUTATION")
emit(f"TSV sha256 {tsv_hash} expected {EXPECT_TSV} {'PASS' if tsv_hash==EXPECT_TSV else 'FAIL'}")
emit(f"PE sha256 {pe_hash} expected {EXPECT_PE} {'PASS' if pe_hash==EXPECT_PE else 'FAIL'}")
assert tsv_hash == EXPECT_TSV and pe_hash == EXPECT_PE

want_rows = set()
for b in BODIES.values():
    want_rows.update((b["start"], b["end"], b["entry"], b["store"], b["load"]))
call_vas = set(CALLS)
want_rows.update(call_vas)
for va, (_, load_va, _, _, _) in CALLS.items():
    call_vas.add(va); want_rows.add(load_va)
want_rows.add(0x477be0)
rows = {}
row_count = 0
with TSV.open("r", encoding="utf-8") as fh:
    for n, line in enumerate(fh, 1):
        row_count += 1
        f = line.rstrip("\n").split("\t")
        va = int(f[0], 16)
        if va in want_rows:
            rows.setdefault(va, []).append((n, va, bytes.fromhex(f[1]), f[2], f[3]))
        if any(b["start"] <= n <= b["end"] for b in BODIES.values()):
            pass
emit(f"TSV rows {row_count} expected {EXPECT_ROWS} {'PASS' if row_count==EXPECT_ROWS else 'FAIL'}")
assert row_count == EXPECT_ROWS

# Re-stream once for preserving row order; the second stream is still lite (no detail decode).
body_rows = {k: [] for k in BODIES}
windows = {va: [] for va in CALLS}
with TSV.open("r", encoding="utf-8") as fh:
    for n, line in enumerate(fh, 1):
        f = line.rstrip("\n").split("\t")
        va = int(f[0], 16)
        rec = (n, va, bytes.fromhex(f[1]), f[2], f[3])
        for key, b in BODIES.items():
            if b["start"] <= n <= b["end"]:
                body_rows[key].append(rec)
        for call_va in CALLS:
            if rec[1] < call_va:
                windows[call_va].append(rec)
                if len(windows[call_va]) > 21:
                    windows[call_va].pop(0)
for va in CALLS:
    assert len(windows[va]) >= 20
    windows[va] = windows[va][-20:]

def decode(rec):
    ins = next(md.disasm(rec[2], rec[1]))
    return ins

def at(va):
    hits = rows.get(va, [])
    assert len(hits) == 1, (hex(va), len(hits))
    return hits[0]

provenance = {}
for key, b in BODIES.items():
    br = body_rows[key]
    assert len(br) == b["end"] - b["start"] + 1
    assert br[0][0] == b["start"] and br[-1][0] == b["end"]
    sr = at(b["store"])
    assert sr[2].hex() == b["expect_store"]
    assert pe[b["store"]-IB:b["store"]-IB+len(sr[2])] == sr[2]
    pre = [r for r in br if b["entry"] <= r[1] <= b["store"]]
    exact = literal = calls = jmps = skips = rets = obj = 0
    jump_targets = []
    for r in pre:
        ins = decode(r)
        if writes_slot(ins, b["slot"]):
            exact += 1
        if has_literal(ins, 0x7e4e78):
            literal += 1
        if ins.id == X86_INS_CALL:
            calls += 1
        if ins.id == X86_INS_JMP:
            jmps += 1
            jump_targets.append(ins.op_str)
            tgt = int(ins.op_str, 16) if ins.op_str.startswith("0x") else None
            if tgt is not None and tgt > b["store"]:
                skips += 1
        if ins.mnemonic == "ret":
            rets += 1
        if (ins.mnemonic == "lea" and len(ins.operands) > 1
                and ins.operands[0].type == CS_OP_REG and ins.reg_name(ins.operands[0].reg) == "ecx"):
            obj += 1
    ctor_check = False
    ctor_addrs = []
    for r in pre:
        ins = decode(r)
        if ins.id != X86_INS_CALL or not ins.op_str.startswith("0x"):
            continue
        target = int(ins.op_str, 16)
        if target != 0x477be0:
            continue
        tr = at(target)
        strand = pe[target-IB:target-IB+96]
        if "c706b84d7e00" in strand.hex() or "c745" in strand.hex() and "b84d7e00" in strand.hex():
            ctor_check = True
            ctor_addrs.append(hex(r[1]))
    verdict = "ENTRY_PATH_VPTR" if exact and jmps == 0 and obj and ctor_check else "TEMPORARY_LOCAL"
    provenance[key] = {"exact": exact, "literal": literal, "calls": calls, "jmps": jmps,
                       "skips": skips, "rets": rets, "obj": obj, "ctor": ctor_check,
                       "ctor_calls": ctor_addrs, "jumps": jump_targets, "verdict": verdict}
    emit(f"BODY {key} store={hex(b['store'])} exact_writes={exact} literal={literal} calls={calls} "
         f"jmp={jmps} skip={skips} ret={rets} obj_lea_ecx={obj} ctor={ctor_check} verdict={verdict}")

call_results = {}
for va, (expect_bytes, load_va, expect_load, expect_slot, expect_ecx) in CALLS.items():
    ar = at(va)
    assert ar[2].hex() == expect_bytes and pe[va-IB:va-IB+len(ar[2])] == ar[2]
    lr = at(load_va)
    assert lr[2].hex() == expect_load and pe[load_va-IB:load_va-IB+len(lr[2])] == lr[2]
    win = windows[va]
    assert len(win) == 20, (hex(va), len(win))
    nearest_ecx = None
    edx_arg = False
    pushes = 0
    direct_calls = 0
    bad_branch = 0
    for r in win:
        ins = decode(r)
        if ins.mnemonic == "ecx" or (ins.operands and ins.operands[0].type == CS_OP_REG
                                     and ins.reg_name(ins.operands[0].reg) == "ecx"):
            nearest_ecx = (hex(r[1]), (ins.mnemonic + " " + ins.op_str).strip())
        if r[1] >= load_va:
            if ins.id == X86_INS_PUSH:
                pushes += 1
                if "edx" in (ins.op_str or ""):
                    edx_arg = True
            if (ins.mnemonic == "mov" and len(ins.operands) == 2
                    and ins.operands[0].type == CS_OP_MEM and "edx" in slot_str(ins.operands[0], ins)):
                edx_arg = True
            if ins.id == X86_INS_CALL and ins.op_str.startswith("0x"):
                direct_calls += 1
            if ins.mnemonic == "jmp" or ins.mnemonic == "ret":
                bad_branch += 1
    target_ok = ("edx" in ar[4]) and ("[edx" in ar[4])
    this_ok = nearest_ecx is not None and not edx_arg
    if this_ok and target_ok:
        verdict = "THIS_DISPATCH"
    elif edx_arg:
        verdict = "ARG_ONLY"
    elif this_ok != target_ok:
        verdict = "MIXED"
    else:
        verdict = "INCONCLUSIVE"
    call_results[hex(va)] = {"load": hex(load_va), "ecx": nearest_ecx, "pushes": pushes,
                            "direct_calls": direct_calls, "bad_branch": bad_branch,
                            "edx_arg": edx_arg, "this": this_ok, "dispatch": target_ok,
                            "verdict": verdict}
    emit(f"CALL {hex(va)} load={hex(load_va)} nearest_ecx={nearest_ecx} pushes={pushes} "
         f"direct_calls={direct_calls} ret_jmp={bad_branch} edx_arg={edx_arg} "
         f"this={this_ok} dispatch={target_ok} verdict={verdict}")

final_a = "H1" if any(v["verdict"] == "ENTRY_PATH_VPTR" for v in provenance.values()) else "H2"
this_count = sum(1 for v in call_results.values() if v["verdict"] == "THIS_DISPATCH")
final_b = "H1" if this_count >= 2 else ("H2" if this_count == 0 else "C-ARG")
emit(f"FINAL_A {final_a} FINAL_B {final_b} THIS_DISPATCH_COUNT {this_count}")

cardA_result = (ROOT / "_r323/cardA/result.txt").read_bytes()
cardB_result = (ROOT / "_r323/cardB/result.txt").read_bytes()
summaryA = (ROOT / "_r323/cardA/SUMMARY_A.md").read_bytes()
summaryB = (ROOT / "_r323/cardB/SUMMARY_B.md").read_bytes()
emit(f"CARD_A_RESULT sha256={hashlib.sha256(cardA_result).hexdigest()} CR={cardA_result.count(bytes([13]))} BT={cardA_result.count(bytes([96]))}")
emit(f"CARD_B_RESULT sha256={hashlib.sha256(cardB_result).hexdigest()} CR={cardB_result.count(bytes([13]))} BT={cardB_result.count(bytes([96]))}")
emit(f"SUMMARY_A sha256={hashlib.sha256(summaryA).hexdigest()} CR={summaryA.count(bytes([13]))} BT={summaryA.count(bytes([96]))}")
emit(f"SUMMARY_B sha256={hashlib.sha256(summaryB).hexdigest()} CR={summaryB.count(bytes([13]))} BT={summaryB.count(bytes([96]))}")
emit(f"CARD_A_FINAL_LINE={[l for l in cardA_result.decode().splitlines() if l.startswith('FINAL_VERDICT')]}")
emit(f"CARD_B_FINAL_LINE={[l for l in cardB_result.decode().splitlines() if l.startswith('FINAL VERDICT')]}")
emit(f"SUMMARY_A_VPTR_PROVENANCE={b'vptr provenance' in summaryA.lower()}")
emit(f"SUMMARY_B_THIS_AUDIT={b'this-convention' in summaryB.lower()}")

out = ROOT / "_r323/lead/ruleD_recompute.out"
text = "\n".join(lines) + "\n"
assert "\r" not in text and "`" not in text
out.write_text(text, encoding="utf-8", newline="\n")
print(text)

assert final_a == "H1"
assert final_b == "H1"
assert provenance["A"]["jmps"] == 3 and provenance["A"]["skips"] == 0
assert provenance["B"]["jmps"] == 0
assert all(v["verdict"] == "THIS_DISPATCH" for v in call_results.values())
assert b"FINAL_VERDICT H1" in cardA_result
assert b"FINAL VERDICT H1" in cardB_result
