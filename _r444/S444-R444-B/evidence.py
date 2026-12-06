#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S444-R444-B one-shot STATIC evidence collector.
No process launch, no runtime inference. Bounded Capstone detail windows only.
Outputs: result.txt + EVIDENCE.md (same report); SUMMARY_B.md is authored by main session.
"""
import os, sys, struct, hashlib

EXE  = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT  = "/home/t628/projects/ra2-campaign-forge/_r444/S444-R444-B"
EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
BASE = 0x400000
WINDOWS = [
    (0x7D02BE, 0x110, "W1_FUNC_7D02BE"),
    (0x7CF7A0, 0x80,  "W2_7CF7A0"),
    (0x7CFAE0, 0x80,  "W3_7CFAE0"),
]
KEY = {
    0x7D02D9: "KEY_A: add ecx,[eax+0xc]",
    0x7D0308: "KEY_B: second-level deref of eax",
    0x7D030B: "KEY_C: and dword ptr [eax+ecx*4+0xc4],0",
}
REFS = [0x7CF7AD, 0x7CFAFA, 0x7CFB64, 0x7CFC0A]
TRACK_ADDRS = (0xB78B88, 0xB78B8C, 0xB78B90)

os.makedirs(OUT, exist_ok=True)

import pefile
from capstone import *
from capstone.x86 import *
try:
    from capstone import CS_AC_WRITE as _ACW
except Exception:
    _ACW = 2

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.syntax = CS_OPT_SYNTAX_INTEL

R = []
def e(s=""):
    R.append(str(s))

# ---------------------------------------------------------------- 0. env/hash/PE
data = open(EXE, "rb").read()
sha = hashlib.sha256(data).hexdigest()
e("## 0. 环境 / 输入校验 / PE 段表")
e(f"python={sys.version.split()[0]}  capstone={'.'.join(map(str, cs_version()))}")
e(f"EXE={EXE}")
e(f"EXE_SIZE={len(data)}  (0x{len(data):x})")
e(f"SHA256_ACTUAL={sha}")
e(f"SHA256_EXPECT={EXPECT}")
e(f"SHA256_MATCH={sha == EXPECT}")
try:
    pe = pefile.PE(EXE, fast_load=True)
    imgbase = pe.OPTIONAL_HEADER.ImageBase
    e(f"ImageBase={imgbase:#x}  SectionCount={len(pe.sections)}")
    for s in pe.sections:
        nm = s.Name.rstrip(b"\0").decode("latin1", "replace")
        e(f"SECTION {nm:8s} VA={imgbase+s.VirtualAddress:#010x} RVA={s.VirtualAddress:#08x} "
          f"RAW={s.PointerToRawData:#08x} VSIZE={s.Misc_VirtualSize:#08x} RAWSIZE={s.SizeOfRawData:#08x}")
    tsect = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"][0]
    tva  = imgbase + tsect.VirtualAddress
    traw = tsect.PointerToRawData
    tsz  = tsect.SizeOfRawData
    e(f"TEXT VA={tva:#x} RAW={traw:#x} SIZE={tsz:#x}  (VA-BASE)==RAW : {(tva-BASE)==traw}")
except Exception as ex:
    e(f"PEFILE_ERROR={ex!r} -- fallback VA-BASE mapping")
    tva, traw, tsz = BASE + 0x1000, 0x1000, len(data) - 0x1000

def raw(va):
    return va - BASE

def rd(va, n):
    return data[raw(va):raw(va) + n]

def rname(ins, rid):
    try:
        return ins.reg_name(rid)
    except Exception:
        try:
            return md.reg_name(rid)
        except Exception:
            return f"R{rid}"

GPR = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
ALU2 = {"mov", "add", "sub", "and", "or", "xor", "adc", "sbb", "shl", "shr",
        "sar", "rol", "ror", "imul", "lea", "movzx", "movsx", "xchg"}
ALU1 = {"inc", "dec", "neg", "not", "pop", "bswap"}

def opwr(op):
    return bool(getattr(op, "access", 0) & _ACW)

def memdesc(ins, op, symbolic=False, state=None):
    m = op.mem
    def rr(rid):
        n = rname(ins, rid)
        if symbolic and state and n in state:
            return f"{{{n}:={state[n]}}}"
        return n
    p = []
    if m.segment:
        p.append(rr(m.segment))
    if m.base:
        p.append(rr(m.base))
    if m.index:
        p.append(f"{rr(m.index)}*{m.scale}")
    p.append(f"disp={m.disp:#x}")
    return "mem[" + " ".join(p) + "]"

def opdesc(ins, op, symbolic=False, state=None):
    if op.type == X86_OP_REG:
        return rname(ins, op.reg)
    if op.type == X86_OP_IMM:
        return f"imm={op.imm:#x}"
    if op.type == X86_OP_MEM:
        return memdesc(ins, op, symbolic, state)
    return f"op_type_{op.type}"

def sym(ins, op, state):
    if op.type == X86_OP_REG:
        n = rname(ins, op.reg)
        return state.get(n, f"?{n}")
    if op.type == X86_OP_IMM:
        return f"{op.imm:#x}"
    if op.type == X86_OP_MEM:
        return memdesc(ins, op, True, state)
    return "?"

def literal_hits(opstr):
    out = []
    for a in TRACK_ADDRS:
        toks = (f"0x{a:X}", f"0x{a:x}")
        if any(t in opstr for t in toks):
            out.append(a)
    return out

def disasm(va, n):
    return list(md.disasm(rd(va, n), va))

def dump_window(va, n, tag):
    insns = disasm(va, n)
    e(f"\n### {tag}  VA={va:#010x}  SIZE={n:#x}  INSN_COUNT={len(insns)}")
    e("| VA | BYTES | MNEMONIC | OPERANDS |")
    e("|---|---|---|---|")
    for i in insns:
        e(f"| {i.address:#010x} | {i.bytes.hex()} | {i.mnemonic} | {i.op_str} |")
    return insns

def reg_dests(ins):
    m, ops = ins.mnemonic, ins.operands
    if m in ("test", "cmp", "push", "call", "jmp", "ret"):
        base = []
    elif m in ALU2 and len(ops) >= 2 and ops[0].type == X86_OP_REG:
        base = [rname(ins, ops[0].reg)]
        if m == "xchg" and ops[1].type == X86_OP_REG:
            base.append(rname(ins, ops[1].reg))
    elif m in ALU1 and len(ops) >= 1 and ops[0].type == X86_OP_REG:
        base = [rname(ins, ops[0].reg)]
    else:
        base = []
    if m in ("mul", "div", "idiv"):
        base += ["eax", "edx"]
    if m == "cdq":
        base += ["edx"]
    return [d for d in dict.fromkeys(base) if d in GPR]

def new_value(ins, state):
    m, ops = ins.mnemonic, ins.operands
    if m == "xor" and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG \
            and ops[0].reg == ops[1].reg:
        return "ZERO"
    if m == "mov" and len(ops) == 2:
        return f"mov({sym(ins, ops[1], state)})"
    if m == "lea" and len(ops) == 2:
        return f"lea({sym(ins, ops[1], state)})"
    if m in ALU2 and m not in ("test", "cmp", "xchg") and len(ops) >= 2:
        return f"{m}({sym(ins, ops[0], state)},{sym(ins, ops[1], state)})"
    if m in ALU1 and len(ops) >= 1:
        return f"{m}({sym(ins, ops[0], state)})"
    return f"DEF:{m}@{ins.address:#x}"

# ---------------------------------------------------------------- 1..3 windows
firstret = {}
win_insns = {}
for va, n, tag in WINDOWS:
    insns = dump_window(va, n, tag)
    win_insns[tag] = insns
    fr = None
    for i in insns:
        if i.mnemonic.startswith("ret"):
            fr = i.address
            break
    firstret[tag] = fr
    e(f"FIRST_RET[{tag}] = {('#0x%08x' % fr) if fr else 'NONE_WITHIN_WINDOW'}")

# ---------------------------------------------------------------- 4. W1 flow
W1 = win_insns["W1_FUNC_7D02BE"]
e("\n## 4. W1 寄存器数据流（eax/ecx/edx 标 ***）/ 绝对地址访存 / call-jmp")
e("| VA | MNEM | DEST <= SYMBOLIC | B78B* 字面 |")
e("|---|---|---|---|")
state = {}
flow_log = []
abs_mem = []
cjmp = []
fr1 = firstret["W1_FUNC_7D02BE"]
for i in W1:
    hits = literal_hits(i.op_str)
    dests = reg_dests(i)
    if dests:
        nv = new_value(i, state)
        cells = []
        for d in dests:
            state[d] = nv
            mark = "***" if d in ("eax", "ecx", "edx") else ""
            cells.append(f"{mark}{d} <= {nv}")
        e(f"| {i.address:#010x} | {i.mnemonic} | {'; '.join(cells)} | "
          f"{','.join(hex(a) for a in hits) if hits else ''} |")
        flow_log.append((i.address, i.mnemonic, dests[:], nv, hits[:]))
    elif hits:
        e(f"| {i.address:#010x} | {i.mnemonic} | (no GPR dest) | "
          f"{','.join(hex(a) for a in hits)} |")
    # absolute memory operands anywhere in W1
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            a = op.mem.disp & 0xffffffff
            abs_mem.append((i.address, i.mnemonic, i.bytes.hex(), a,
                            "W" if opwr(op) else ("W?" if i.mnemonic in
                            ("mov", "add", "sub", "and", "or", "xor", "inc", "dec")
                            and i.operands and op is i.operands[0] else "R")))
    if i.mnemonic in ("call", "jmp"):
        before = (fr1 is None) or (i.address < fr1)
        cjmp.append((i.address, i.mnemonic, i.op_str, i.bytes.hex(), before))

e("\n-- W1 首 ret 之前的 call/jmp --")
if cjmp:
    for a, m, o, b, before in cjmp:
        e(f"  {a:#010x} bytes={b} {m} {o}  before_first_ret={before}")
else:
    e("  (none)")

e("\n-- W1 所有绝对寻址 [imm32] 访存（含读，W=写）--")
if abs_mem:
    for a, m, b, addr, rw in abs_mem:
        e(f"  ABS {a:#010x} bytes={b} {m} [{addr:#010x}] RW={rw}")
        # referenced absolute slot context: which of the three tracked globals
        if addr in TRACK_ADDRS:
            e(f"       TRACKED_SLOT {addr:#010x}; "
              f"eax/ecx/edx state immediately before = " +
              " | ".join(f"{r}={state.get(r, '<unset>')}" for r in ("eax", "ecx", "edx")))
else:
    e("  (none)")

e("\n-- KEY 指令前后各 4 条（W1 内）--")
idx_by_va = {i.address: k for k, i in enumerate(W1)}
for kva, label in KEY.items():
    b = rd(kva, 8)
    e(f"\nKEY {kva:#010x}  {label}")
    e(f"  精确字节(8)={b.hex()}   正控预期='83a488c400000000' -> {b.hex() == '83a488c400000000'}")
    k = idx_by_va.get(kva)
    if k is None:
        e("  NOT_FOUND_IN_W1")
        continue
    for j in range(max(0, k - 4), min(len(W1), k + 5)):
        ii = W1[j]
        tagx = " <== KEY" if ii.address == kva else ""
        e(f"  {'>>' if ii.address == kva else '  '} {ii.address:#010x} {ii.bytes.hex():<20s} "
          f"{ii.mnemonic:<7s} {ii.op_str}{tagx}")

e("\n-- W1 关键寄存器状态快照（在 KEY 点）--")
for kva in KEY:
    snap = {}
    applied = []
    for a, m, ds, nv, hits in flow_log:
        if a <= kva:
            applied.append((a, m, ds, nv))
    for a, m, ds, nv in applied:
        for d in ds:
            snap[d] = (a, nv)
    cells = []
    for r in ("eax", "ecx", "edx"):
        sa, sv = snap.get(r, (None, "<unset>"))
        loc = f"{sa:#x}" if isinstance(sa, int) else "<unset>"
        cells.append(f"{r}={sv} [set@{loc}]")
    e(f"  @{kva:#010x}: " + " | ".join(cells))

# ---------------------------------------------------------------- 5. W2/W3 track
e("\n## 5. W2/W3 内 B78B88/8C/90 引用点与 eax/ecx 状态")
for va, n, tag in WINDOWS[1:]:
    insns = win_insns[tag]
    e(f"\n-- {tag} (first_ret={('#0x%08x' % firstret[tag]) if firstret[tag] else 'NONE'}) --")
    st = {}
    for i in insns:
        hits = literal_hits(i.op_str)
        dests = reg_dests(i)
        if hits:
            e(f"  HIT {i.address:#010x} {i.bytes.hex()} {i.mnemonic} {i.op_str} "
              f"literals={[hex(h) for h in hits]}")
            e(f"       eax={st.get('eax','<unset>')}  ecx={st.get('ecx','<unset>')}  "
              f"edx={st.get('edx','<unset>')}")
        if dests:
            nv = new_value(i, st)
            for d in dests:
                st[d] = nv

# ---------------------------------------------------------------- 6. controls
e("\n## 6. 正控 / 反控（同一次运行）")
pc1_actual = rd(0x7D030B, 8).hex()
pc2_actual = rd(0x7CFB03, 5).hex()
e(f"POS1 0x7D030B bytes(8) = {pc1_actual}  expect 83a488c400000000  MATCH={pc1_actual == '83a488c400000000'}")
e(f"POS2 0x7CFB03 bytes(5) = {pc2_actual}  expect a3908bb700(mov [0xB78B90],eax)  MATCH={pc2_actual == 'a3908bb700'}")
# zero-check that the 0x7CFB03 instruction really is a write of 90 to B78B90
for i in disasm(0x7CFB03, 0x20):
    if i.address == 0x7CFB03:
        e(f"POS2 decoded = {i.address:#010x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        break

# ---------------------------------------------------------------- 7. literal xref
e("\n## 7. 0xB78B8C 全 .text imm32 字面字节扫描（不做 detail 全段）")
pat8c = struct.pack("<I", 0x00B78B8C)
pat8e = struct.pack("<I", 0x00B78B8E)
hits8c = []
for off in range(0, max(0, tsz - 4)):
    if data[traw + off: traw + off + 4] == pat8c:
        hits8c.append(tva + off)
hits8e = []
for off in range(0, max(0, tsz - 4)):
    if data[traw + off: traw + off + 4] == pat8e:
        hits8e.append(tva + off)
e(f"LITERAL 8C 8B B7 00 (0x00B78B8C) .text HITS={len(hits8c)}")
e(f"  VA list = {[hex(x) for x in hits8c]}")
e(f"NEGCTRL LITERAL 8E 8B B7 00 (0x00B78B8E, fictitious) .text HITS={len(hits8e)}  "
  f"EXPECT_ZERO={len(hits8e) == 0}")
e(f"  VA list = {[hex(x) for x in hits8e]}")

def covering_insn(hva):
    for back in range(1, 9):
        s = hva - back
        try:
            ins = next(md.disasm(rd(s, 16), s), None)
        except Exception:
            ins = None
        if ins and ins.address <= hva < ins.address + ins.size \
                and ("0xB78B8C" in ins.op_str or "0xb78b8c" in ins.op_str):
            return ins
    return None

def owner_window(va):
    for wva, wn, tag in WINDOWS:
        if wva <= va < wva + wn:
            return tag, firstret[tag]
    return "OUTSIDE_ALL_THREE_WINDOWS", None

def encode_kind(ins):
    if not ins.operands:
        return "no-operand"
    ob = ins.bytes[0]
    if ob in (0xA0, 0xA1, 0xA2, 0xA3):
        return "MOFFS (A0/A1/A2/A3) absolute disp32, no ModRM"
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 \
                and (op.mem.disp & 0xffffffff) == 0xB78B8C:
            return "ModRM/SIB mod=00 rm=101 absolute disp32"
    for op in ins.operands:
        if op.type == X86_OP_IMM and op.imm == 0xB78B8C:
            return "imm32 literal (address used as data, NOT a memory deref)"
    return "other"

def rw_kind(ins):
    w = []
    for op in ins.operands:
        if op.type == X86_OP_MEM and (op.mem.disp & 0xffffffff) == 0xB78B8C:
            w.append("W" if opwr(op) else "R")
        if op.type == X86_OP_IMM and op.imm == 0xB78B8C:
            w.append("IMM-DATA")
    return ",".join(w) if w else "?"

def report_ref(hva, label):
    ctx = rd(hva - 6, 12).hex()
    e(f"\nREF {label}  VA={hva:#010x}")
    e(f"  +/-6 raw bytes ({hva-6:#x}..{hva+5:#x}) = {ctx}")
    e(f"  bytes@VA(8) = {rd(hva, 8).hex()}")
    ins = covering_insn(hva)
    if ins is None:
        e("  DECODE: no covering instruction found within 8-byte lookback")
    else:
        e(f"  DECODE: {ins.address:#010x} {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
        e(f"  ENCODING={encode_kind(ins)}   RW={rw_kind(ins)}")
    ow, fr = owner_window(ins.address if ins else hva)
    frs = f"{fr:#010x}" if fr else "NONE_WITHIN_WINDOW"
    e(f"  OWNER_WINDOW={ow}  FIRST_RET={frs}")

e("\n## 9. 指定的 4 处 0xB78B8C 引用逐处复核（含指令起点寄存器快照）")
for a in REFS:
    report_ref(a, "SPECIFIED")
    ins = covering_insn(a)
    if ins is None:
        continue
    # recompute GPR state up to ins.address within its owner window
    owin, _ = owner_window(ins.address)
    if owin.startswith("W"):
        pool = win_insns.get(owin, [])
    else:
        pool = disasm(ins.address - 0x40, 0x50)
    stx = {}
    for q in pool:
        if q.address > ins.address:
            break
        for d in reg_dests(q):
            stx[d] = new_value(q, stx)
    e(f"       REGTX@INSN eax={stx.get('eax','<unset>')} ecx={stx.get('ecx','<unset>')} "
      f"edx={stx.get('edx','<unset>')} esi={stx.get('esi','<unset>')}")
    # byte-level co-occurrence: is there any abs [0xB78B90]/[0xB78B88] in same bounded window?
    co = []
    for q in pool:
        for op in q.operands:
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0 \
                    and (op.mem.disp & 0xffffffff) in (0xB78B90, 0xB78B88):
                co.append((q.address, q.mnemonic, q.op_str, q.bytes.hex(),
                           op.mem.disp & 0xffffffff))
    e(f"       SAME_WINDOW_90_88_HITS={len(co)}")
    for t in co:
        e(f"         SAMEWIN {t[0]:#010x} {t[1]} {t[2]} bytes={t[3]} slot={t[4]:#x}")

e("\n## 9b. 全扫描命中的全部 0xB78B8C 字面（逐处）")
for a in hits8c:
    report_ref(a, "SCAN")

# ---------------------------------------------------------------- 10. summary data
e("\n## 10. 机器可判据汇总")
e(f"KEY_B second-level deref bytes = {rd(0x7D0308, 8).hex()}")
e(f"KEY_A bytes = {rd(0x7D02D9, 8).hex()}")
e(f"KEY_C bytes = {rd(0x7D030B, 8).hex()}")
e(f"POS1_MATCH={pc1_actual == '83a488c400000000'} POS2_MATCH={pc2_actual == 'a3908bb700'} "
  f"NEG_ZERO={len(hits8e) == 0}")
e(f"SHA256_MATCH={sha == EXPECT}")
e("\nACTUAL_ROUNDS: <PENDING_MAIN_SESSION_FILL>")
e("OVERTIME: <PENDING_MAIN_SESSION_FILL>")
e("METHOD: static-only; bounded detail windows; full-.text scan is raw-byte imm32 literal only.")
e("CAVEAT: no data-equivalence promoted to function-pointer semantics or runtime object identity.")

report = "\n".join(R) + "\n"
with open(os.path.join(OUT, "result.txt"), "w", encoding="utf-8") as f:
    f.write(report)
with open(os.path.join(OUT, "EVIDENCE.md"), "w", encoding="utf-8") as f:
    f.write("# S444-R444-B 静态取证证据（自动生成，静态只读；结论见 SUMMARY_B.md）\n\n" + report)
print(report, end="")
print(f"[WRITE] {os.path.join(OUT, 'result.txt')} lines={report.count(chr(10))} "
      f"sha256={hashlib.sha256(report.encode()).hexdigest()}")
print(f"[WRITE] {os.path.join(OUT, 'EVIDENCE.md')} lines={report.count(chr(10))+2}")
