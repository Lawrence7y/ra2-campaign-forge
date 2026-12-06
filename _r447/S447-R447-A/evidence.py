#!/usr/bin/env python3
"""S447-R447-A one-shot static evidence collector (t628, no dynamic execution)."""
import hashlib
import re
from pathlib import Path

import pefile
from capstone import (Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE)
try:
    from capstone.x86_const import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
except Exception:  # pragma: no cover
    X86_OP_REG, X86_OP_IMM, X86_OP_MEM = 1, 2, 3

EXE = Path("/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe")
OUT = Path("/home/t628/projects/ra2-campaign-forge/_r447/S447-R447-A")
IMAGE_BASE = 0x400000
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"

OUT.mkdir(parents=True, exist_ok=True)
data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
OUT.mkdir(parents=True, exist_ok=True)

lines = []
def emit(s=""):
    lines.append(str(s))

def raw(va, n):
    off = va - IMAGE_BASE
    return data[off:off+n]

def hx(b):
    return b.hex()

def norm(s):
    return re.sub(r"\s+", "", str(s)).lower()

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_nodetail = Cs(CS_ARCH_X86, CS_MODE_32)
md_nodetail.detail = False

def regname(r):
    try:
        return md.reg_name(r)
    except Exception:
        return f"reg{r}"

def op_text(op):
    if op.type == X86_OP_REG:
        return regname(op.reg)
    if op.type == X86_OP_IMM:
        v = op.imm & 0xffffffff
        return hex(v)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        segments = getattr(m, "segment", None)
        if segments:
            parts.append(regname(segments))
        if m.base:
            parts.append(regname(m.base))
        if m.index:
            parts.append(f"{regname(m.index)}*{m.scale}")
        if m.disp:
            d = m.disp
            if d < 0 and (m.base or m.index):
                parts.append(f"-{hex(-d)}")
            else:
                parts.append(hex(d & 0xffffffff if d >= 0 else d))
        return "[" + "+".join(parts if parts else ["0"]) + "]"
    return f"op_unknown_{op.type}"

def access_str(op):
    a = []
    if op.access & CS_AC_READ:
        a.append("R")
    if op.access & CS_AC_WRITE:
        a.append("W")
    return "".join(a) or "-"

def decode(start_va, end_va, detail=True):
    off0 = start_va - IMAGE_BASE
    off1 = end_va - IMAGE_BASE
    engine = md if detail else md_nodetail
    out = []
    for ins in engine.disasm(data[off0:off1], start_va):
        ops = []
        if detail:
            for i, op in enumerate(ins.operands):
                ops.append({
                    "idx": i,
                    "text": op_text(op),
                    "access": access_str(op),
                    "type": op.type,
                    "base": regname(op.mem.base) if op.type == X86_OP_MEM and op.mem.base else None,
                    "disp": op.mem.disp if op.type == X86_OP_MEM else None,
                    "imm": op.imm if op.type == X86_OP_IMM else None,
                })
            regs_w = [regname(r) for r in ins.regs_write]
            regs_r = [regname(r) for r in ins.regs_read]
        else:
            regs_w, regs_r = [], []
        out.append({
            "va": ins.address,
            "bytes": ins.bytes.hex(),
            "mnem": ins.mnemonic,
            "opstr": ins.op_str,
            "ops": ops,
            "regs_write": regs_w,
            "regs_read": regs_r,
            "end": ins.address + ins.size,
        })
    return out

def ins_line(ins, tag=""):
    ops = " | ".join(f"op{o['idx']}={o['text']}:{o['access']}" for o in ins["ops"])
    rw = ""
    if ins["regs_write"]:
        rw += f" implicitW={','.join(ins['regs_write'])}"
    if ins["regs_read"]:
        rw += f" implicitR={','.join(ins['regs_read'])}"
    return f"{ins['va']:#010x}  {ins['bytes']:<20} {ins['mnem']:<8} {ins['opstr']:<36} {tag}{ops}{rw}"

# ---------------------------------------------------------------- header
emit("S447-R447-A EVIDENCE — 0x7CF7BD leaf return source and 0x7CF7E8 second-argument provenance")
emit(f"EXE: {EXE}")
emit(f"SHA256 observed: {sha}")
emit(f"SHA256 expected: {EXPECT_SHA}")
emit(f"SHA256 match: {sha == EXPECT_SHA}")
emit(f"VA->raw rule used: VA - {IMAGE_BASE:#x}")
emit(f"实际轮次: __TO_BE_FILLED__")
emit(f"OVERTIME: __TO_BE_FILLED__")
emit("Mode: static bytes + Capstone x86-32 only; gamemd.exe not launched; no runtime identity/func-ptr inference.")
emit()

# ---------------------------------------------------------------- PE mapping
pe = pefile.PE(str(EXE), fast_load=True)
emit("== PE section mapping sanity ==")
def sec_info(va):
    for s in pe.sections:
        va0 = s.VirtualAddress + IMAGE_BASE
        span = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va0 <= va < va0 + span:
            name = s.Name.rstrip(b"\0").decode("ascii", "replace")
            off = s.PointerToRawData + (va - va0)
            exec_flag = bool(s.Characteristics & 0x20000000)
            return name, off, exec_flag
    return None, None, None

for va in (0x7CF7BD, 0x7CF7F1, 0x7CFB03, 0x7C93F0, 0x7D0F80, 0x7D0FD8, 0x7D101C):
    nm, off, ex = sec_info(va)
    emit(f"{va:#010x} section={nm} section_raw={off if off is None else hex(off)} subtract_raw={hex(va-IMAGE_BASE)} match={off == va-IMAGE_BASE} executable={ex}")
emit()

# ---------------------------------------------------------------- leaf function
LEAF = 0x7CF7BD
leaf_ins = decode(LEAF, LEAF + 0x40, detail=True)
first_ret_idx = None
for i, ins in enumerate(leaf_ins):
    if ins["mnem"] in ("ret", "retn", "iretw", "iretd"):
        first_ret_idx = i
        break
if first_ret_idx is None:
    first_ret_idx = len(leaf_ins) - 1
leaf_ins = leaf_ins[:first_ret_idx+1]
leaf_end = leaf_ins[-1]["end"]

emit("== 0x7CF7BD leaf function, detail=True, VA..first ret ==")
for ins in leaf_ins:
    defs, reads = [], []
    for o in ins["ops"]:
        if o["text"] in ("eax", "ax", "al", "ah"):
            if "W" in o["access"]:
                defs.append(o["text"])
            if "R" in o["access"]:
                reads.append(o["text"])
    for r in ins["regs_write"]:
        if r in ("eax", "ax", "al", "ah"):
            defs.append(r + "(implicit)")
    for r in ins["regs_read"]:
        if r in ("eax", "ax", "al", "ah"):
            reads.append(r + "(implicit)")
    tag = ""
    if defs:
        tag += f"EAX_DEF={','.join(defs)} "
    if reads:
        tag += f"EAX_READ={','.join(reads)} "
    emit(ins_line(ins, tag))
emit(f"leaf extent: {LEAF:#x} .. {leaf_end:#x} ({leaf_end-LEAF} bytes), first ret at {leaf_ins[-1]['va']:#x}")
emit()

emit("== 0x7CF7BD boundary alignment check (+/-0x20 raw hex) ==")
emit(f"before[-0x20]: {hx(raw(LEAF-0x20,0x20))}")
emit(f"at_entry[0x00]: {hx(raw(LEAF,0x20))}")
emit(f"after_ret:      {hx(raw(leaf_end,0x20))}")
ctx = decode(LEAF - 0x20, leaf_end + 0x20, detail=False)
for ins in ctx:
    tag = "IN_LEAF" if LEAF <= ins["va"] < leaf_end else "CONTEXT"
    crossing = " CROSSES_ENTRY" if ins["va"] < LEAF < ins["end"] else ""
    emit(ins_line(ins, tag + crossing))
emit("Boundary note: CONTEXT decoding from entry-0x20 may be misaligned; authoritative function body is the detail=True block above.")
emit()

# ---------------------------------------------------------------- literal slot counts
emit("== literal byte counts, whole file ==")
slots = {
    "0xB78B90": 0xB78B90,
    "0xB78B88": 0xB78B88,
    "0xB78B8C": 0xB78B8C,
    "0xB78B94": 0xB78B94,  # observed in leaf, added for completeness
    "0xB78B8E(fake)": 0xB78B8E,
}
for label, addr in slots.items():
    b4 = addr.to_bytes(4, "little")
    b5 = b4 + b"\x00"
    emit(f"{label:<16} pattern4={b4.hex()} count4={data.count(b4)} pattern5={b5.hex()} count5={data.count(b5)}")
emit()

# ---------------------------------------------------------------- E8 rel32 xrefs
emit("== whole-file E8 rel32 scan ==")
targets = (0x7CF7BD, 0x7CF7E8)
xrefs = {t: [] for t in targets}
total_e8 = 0
pos = 0
while True:
    i = data.find(b"\xe8", pos)
    if i < 0:
        break
    total_e8 += 1
    if i + 5 <= len(data):
        rel = int.from_bytes(data[i+1:i+5], "little", signed=True)
        caller = i + IMAGE_BASE
        target = (caller + 5 + rel) & 0xffffffff
        if target in xrefs:
            nm, off, ex = sec_info(caller)
            xrefs[target].append((caller, target, i, rel, nm, ex))
    pos = i + 1
emit(f"total_E8_opcode_bytes={total_e8}")
for t in targets:
    emit(f"xref target {t:#x}: all-file count={len(xrefs[t])} executable-section count={sum(1 for x in xrefs[t] if x[5])}")
    for caller, target, off, rel, nm, ex in xrefs[t]:
        emit(f"  caller={caller:#010x} rel32={rel:#x} raw={off:#x} section={nm} exec={ex}")
emit()

# ---------------------------------------------------------------- call windows
WINDOWS = [
    ("W1", 0x7C93F0, 0x7C9408),
    ("W2", 0x7D0F80, 0x7D0FD9),
    ("W3", 0x7D0FD8, 0x7D101D),
]
all_windows = {}
emit("== call windows detail=True ==")

def classify(expr):
    e = norm(expr)
    if re.fullmatch(r"0x[0-9a-f]+", e):
        return "LITERAL_IMM"
    m = re.fullmatch(r"\[0x([0-9a-f]+)\]", e)
    if m:
        return "GLOBAL_SLOT[0x" + m.group(1) + "]"
    m = re.fullmatch(r"(?:dword\s+ptr\s*)?\[ebp[+-]0x[0-9a-f]+\]", e)
    if m:
        return "STACK[" + re.sub(r"\s+", "", expr) + "]"
    if e.startswith("[esp+"):
        return "ESP_STACK"
    if e in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"):
        return "REGISTER:" + e
    return "OTHER:" + expr

def find_def(insns, expr, before):
    target = norm(expr)
    for j in range(before - 1, -1, -1):
        xs = insns[j]
        writes = [norm(o["text"]) for o in xs["ops"] if "W" in o["access"]]
        writes += [norm(r) for r in xs["regs_write"]]
        if target in writes:
            return j
    return None

for wname, s, e in WINDOWS:
    insns = decode(s, e, detail=True)
    all_windows[wname] = insns
    emit(f"--- {wname}: {s:#x}..{e:#x} ---")
    for ins in insns:
        emit(ins_line(ins))
    call_idx = None
    for i, ins in enumerate(insns):
        if ins["mnem"] in ("call", "callq") and "0x7cf7e8" in norm(ins["opstr"]):
            call_idx = i
            break
    if call_idx is None:
        emit("NO_DIRECT_CALL_TO_0x7CF7E8_IN_WINDOW")
        emit()
        continue
    pushes = [(i, ins) for i, ins in enumerate(insns[:call_idx]) if ins["mnem"] in ("push", "pushl")]
    emit(f"direct call at {insns[call_idx]['va']:#x}; push count before call={len(pushes)}")
    for k, (i, ins) in enumerate(pushes):
        emit(f"  push#{k+1} {ins['va']:#x} operand={ins['opstr']} category={classify(ins['opstr'])}")
    if len(pushes) >= 2:
        first_i, first = pushes[-1]
        second_i, second = pushes[-2]
        emit(f"cdecl first-arg push  = {first['va']:#x} {first['opstr']}")
        emit(f"cdecl second-arg push = {second['va']:#x} {second['opstr']} category={classify(second['opstr'])}")
        d = find_def(insns, second["opstr"], second_i)
        if d is None:
            emit("second-arg definition: NOT FOUND INSIDE WINDOW")
        else:
            emit(f"second-arg definition: {ins_line(insns[d], 'BACKTRACK_DEF')}")
            d2 = None
            for o in insns[d]["ops"]:
                if "R" in o["access"]:
                    dd = find_def(insns, o["text"], d)
                    if dd is not None:
                        d2 = dd
                        break
            if d2 is not None:
                emit(f"second-arg definition(2nd hop): {ins_line(insns[d2], 'BACKTRACK_DEF2')}")
    emit()

def classify_raw(expr):
    """Classify a raw operand string (Capstone op_str), preserving dword ptr / bracket shape."""
    e = norm(expr)
    m = re.fullmatch(r"(?:dwordptr)?\[(0x[0-9a-f]+)\]", e)
    if m:
        return "GLOBAL_SLOT[" + m.group(1) + "]"
    m = re.fullmatch(r"(?:dwordptr)?\[ebp[+-]0x[0-9a-f]+\]", e)
    if m:
        return "STACK[" + re.sub(r"\s+", "", expr) + "]"
    m = re.fullmatch(r"(?:dwordptr)?\[esp[+-]0x[0-9a-f]+\]", e)
    if m:
        return "CALLER_STACK[" + re.sub(r"\s+", "", expr) + "]"
    if re.fullmatch(r"(?:dwordptr)?\[[a-z][a-z0-9_]*(?:[+-]0x[0-9a-f]+)?\]", e):
        return "MEM_BASE[" + re.sub(r"\s+", "", expr) + "]"
    if re.fullmatch(r"0x[0-9a-f]+", e):
        return "LITERAL_IMM"
    if re.fullmatch(r"[a-z][a-z0-9_]*", e):
        return "REGISTER:" + e
    return "OTHER:" + expr

def find_def_raw(insns, expr, before):
    """Find last instruction before `before` whose first operand writes the raw operand."""
    target = norm(expr)
    for j in range(before - 1, -1, -1):
        xs = insns[j]
        if not xs["ops"]:
            continue
        dst = norm(xs["ops"][0]["text"])
        # normalize "[-0x4]" vs "+-0x4" style differences from Capstone text
        if dst != target and dst.replace("+-", "-") != target.replace("+-", "-"):
            continue
        if "W" not in xs["ops"][0]["access"]:
            continue
        return j
    return None

def find_stack_writer(insns, mem_expr, before):
    """Find last `mov [ebp+disp], src` writing mem_expr; return (idx, src_expr)."""
    target = norm(mem_expr).replace("+-", "-")
    for j in range(before - 1, -1, -1):
        xs = insns[j]
        if xs["mnem"] != "mov" or len(xs["ops"]) < 2:
            continue
        if "W" not in xs["ops"][0]["access"]:
            continue
        dst = norm(xs["ops"][0]["text"]).replace("+-", "-")
        if dst != target:
            continue
        parts = xs["opstr"].split(",", 1)
        if len(parts) < 2:
            continue
        return j, parts[1].strip()
    return None

# ---------------------------------------------------------------- callsite argument analysis
SITES = [
    ("0x7C9406 first arg",  0x7C93E8, 0x7C9405, 0x7C9406),
    ("0x7C9406 second arg", 0x7C93E8, 0x7C9404, 0x7C9406),
    ("0x7D0FD8 first arg",  0x7D0F45, 0x7D0FD5, 0x7D0FD8),
    ("0x7D0FD8 second arg", 0x7D0F45, 0x7D0FD4, 0x7D0FD8),
    ("0x7D101C first arg",  0x7D0F45, 0x7D1019, 0x7D101C),
    ("0x7D101C second arg", 0x7D0F45, 0x7D1018, 0x7D101C),
]
emit("== per-call-site argument provenance (raw operand backtracking) ==")
for label, s, push_va, call_va in SITES:
    insns = decode(s, call_va, detail=True)
    push = next((i for i in insns if i["va"] == push_va), None)
    emit(f"--- {label}: push@{push_va:#x}, call@{call_va:#x}, scan from {s:#x} ---")
    if push is None:
        emit("PUSH NOT FOUND IN SCAN WINDOW")
        emit()
        continue
    idx = insns.index(push)
    expr = push["opstr"]
    emit(f"push insn: {ins_line(push)}")
    emit(f" operand category: {classify_raw(expr)}")
    d = find_def_raw(insns, expr, idx)
    if d is None:
        emit(" body-local definition: NOT FOUND (value predates scan window or set by caller)")
    else:
        emit(f" body-local definition: {ins_line(insns[d], 'BACKTRACK_DEF')}")
        src_idx = None
        src_expr = None
        if insns[d]["mnem"] == "mov" and len(insns[d]["ops"]) >= 2:
            src_expr = insns[d]["opstr"].split(",", 1)[1].strip()
        if src_expr:
            src_idx = find_def_raw(insns, src_expr, d)
            if src_idx is not None:
                emit(f" source definition: {ins_line(insns[src_idx], 'BACKTRACK_SRC')}")
            else:
                emit(f" source expression {src_expr!r} has no body-local definition in scan window")
    if "[" in expr and classify_raw(expr).startswith("STACK"):
        sw = find_stack_writer(insns, expr, idx)
        if sw:
            j, src = sw
            emit(f" stack-slot writer: {ins_line(insns[j], 'STACK_WRITER')} source={src!r} category={classify_raw(src)}")
            sd = find_def_raw(insns, src, j)
            if sd is not None:
                emit(f" stack-slot writer source def: {ins_line(insns[sd], 'STACK_WRITER_SRC')}")
            else:
                emit(f" stack-slot source {src!r} has no body-local definition in scan window")
    emit()

# ---------------------------------------------------------------- controls
emit("== positive / negative controls ==")
def ctrl(name, got, want):
    emit(f"{name}: observed={got} expected={want} pass={got == want}")

ctrl("P1 bytes@0x7CF7BD", hx(raw(0x7CF7BD, 5)), "a1948bb700")
ctrl("P2 bytes@0x7CF7F1", hx(raw(0x7CF7F1, 3)), "8b4d08")
ctrl("P3 bytes@0x7CFB03", hx(raw(0x7CFB03, 5)), "a3908bb700")
ctrl("P4 xref(0x7CF7E8) executable count", sum(1 for x in xrefs[0x7CF7E8] if x[5]), 3)
fake = decode(0x7CF7BC, 0x7CF7BC + 8, detail=False)
emit(f"N1 fake entry 0x7CF7BC bytes={hx(raw(0x7CF7BC,8))} first_insn={fake[0]['bytes'] + ' ' + fake[0]['mnem'] + ' ' + fake[0]['opstr'] if fake else 'NONE'}")
emit(f"    true entry 0x7CF7BD bytes={hx(raw(0x7CF7BD,8))} first_insn={leaf_ins[0]['bytes'] + ' ' + leaf_ins[0]['mnem'] + ' ' + leaf_ins[0]['opstr']}")
ctrl("N1 fake entry differs from true entry", fake[0]["bytes"] != leaf_ins[0]["bytes"] if fake else False, True)
ctrl("N2 fake slot 0xB78B8E pattern5 count", data.count((0xB78B8E).to_bytes(4, "little") + b"\x00"), 0)
emit()

text = "\n".join(lines) + "\n"
(OUT / "result.txt").write_text(text, encoding="utf-8")
(OUT / "EVIDENCE.md").write_text("# S447-R447-A EVIDENCE\n\n```text\n" + text + "```\n", encoding="utf-8")

print(f"wrote {OUT/'result.txt'} ({len(lines)} lines), {OUT/'EVIDENCE.md'}")
print(f"sha_match={sha == EXPECT_SHA} leaf={LEAF:#x}..{leaf_end:#x} ({len(leaf_ins)} insns)")
print(f"xref_7CF7BD={len(xrefs[0x7CF7BD])} xref_7CF7E8={len(xrefs[0x7CF7E8])} exec={sum(1 for x in xrefs[0x7CF7E8] if x[5])}")
for wname, s, e in WINDOWS:
    insn = all_windows[wname]
    calls = [f"{i['va']:#x} {i['opstr']}" for i in insn if i["mnem"] == "call"]
    pushes = [f"{i['va']:#x}:{i['opstr']}" for i in insn if i["mnem"] == "push"]
    print(f"{wname} calls={calls} pushes={pushes}")
