#!/usr/bin/env python3
# S427-R427-C single-pass static evidence collector (consolidated final version)
import os, sys, time, hashlib, struct
START = time.time()
EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r427/S427-R427-C/EVIDENCE.md"
EXPECT = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
os.makedirs(os.path.dirname(OUT), exist_ok=True)
lines = []
def emit(s=""):
    print(s)
    lines.append(str(s))

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

sha = hashlib.sha256(open(EXE,'rb').read()).hexdigest()
emit("## 0. SHA256")
emit(f"- expected: `{EXPECT}`")
emit(f"- actual:   `{sha}`")
emit(f"- match:    {sha == EXPECT}")
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
emit(f"\nImageBase: 0x{IMAGE_BASE:08x}")
emit("\n## 1. sections")
emit("| name | VA | VSize | RawPtr | RawSize | characteristics |")
emit("|---|---|---|---|---|---|")
sections = []
for s in pe.sections:
    nm = s.Name.decode('latin1').rstrip('\x00')
    va = IMAGE_BASE + s.VirtualAddress
    vsz = s.Misc_VirtualSize
    rawp = s.PointerToRawData
    rawsz = s.SizeOfRawData
    sections.append((nm, va, vsz, rawp, rawsz, s.Characteristics))
    emit(f"| {nm} | 0x{va:08x} | 0x{vsz:x} | 0x{rawp:x} | 0x{rawsz:x} | 0x{s.Characteristics:08x} |")

def va_to_off(va):
    for nm, sva, vsz, rawp, rawsz, ch in sections:
        if sva <= va < sva + max(vsz, rawsz):
            delta = va - sva
            if delta < rawsz:
                return rawp + delta, nm
    return None, None

def sec_of(va):
    for nm, sva, vsz, rawp, rawsz, ch in sections:
        if sva <= va < sva + max(vsz, rawsz):
            return nm
    return "<unmapped>"

def read(va, n):
    off, nm = va_to_off(va)
    if off is None:
        raise ValueError(f"va 0x{va:x} unmapped")
    with open(EXE,'rb') as f:
        f.seek(off)
        return f.read(n)

def u32(va):
    return struct.unpack('<I', read(va,4))[0]

emit("\n## 2. 0x7e1668 起 20 dword")
emit("| idx | VA | bytes | LE value | section | note |")
emit("|---|---|---|---|---|---|")
base = 0x7e1668
dw = []
for i in range(20):
    va = base + i*4
    b = read(va,4)
    v = struct.unpack('<I', b)[0]
    dw.append((va,b,v))
    note = ""
    if i == 0: note = "base"
    if i == 2: note = "**+8**"
    if i == 16: note = "**+0x40**"
    emit(f"| {i} | 0x{va:08x} | {b.hex()} | 0x{v:08x} ({v}) | {sec_of(va)} | {note} |")

p40 = dw[16]
p8  = dw[2]
emit(f"\n+0x40 item: VA=0x{p40[0]:08x} bytes={p40[1].hex()} LE=0x{p40[2]:08x}")
emit(f"+8    item: VA=0x{p8[0]:08x} bytes={p8[1].hex()} LE=0x{p8[2]:08x}")

# E8-hit definition (consistent with R426): a dword VALUE is an E8-hit if some
# E8 opcode in .text encodes a direct call whose computed target equals that value.
# Coarse scan with bytes.find (no detail), then re-disasm only the 8-byte sites
# that hit our 20 candidate values.
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
text_sec = next(s for s in sections if s[0] == '.text')
_, tva, tvsz, traw, trsz, _ = text_sec
emit("\n### E8 target-hit scan over .text (dword VALUE is a call target)")
emit(f".text range VA=0x{tva:08x}..0x{tva+tvsz:08x}; raw 0x{traw:x} size 0x{trsz:x}")
with open(EXE,'rb') as f:
    f.seek(traw)
    text = f.read(trsz)
targets = {}
pos = 0
while True:
    pos = text.find(b'\xe8', pos)
    if pos < 0: break
    if pos + 5 <= len(text):
        rel = struct.unpack('<i', text[pos+1:pos+5])[0]
        tgt = (tva + pos + 5 + rel) & 0xffffffff
        targets.setdefault(tgt, []).append(tva + pos)
    pos += 1
emit(f"raw E8 opcode count: {text.count(bytes([0xe8]))}; distinct computed targets: {len(targets)}")
dwvals = {v:i for i,(va,b,v) in enumerate(dw)}
# validated subset: re-disasm only sites whose target is one of the 20 dword values
validated = {}
for val, idx in dwvals.items():
    sites = targets.get(val, [])
    ok = []
    for site in sites:
        off, nm = va_to_off(site)
        if off is None: continue
        chunk = open(EXE,'rb').read()[off:off+8] if False else None
        with open(EXE,'rb') as f:
            f.seek(off); chunk = f.read(8)
        for ins in md.disasm(chunk, site):
            if ins.mnemonic == 'call' and ins.operands and ins.operands[0].type == X86_OP_IMM:
                if ins.operands[0].imm == val:
                    ok.append(site)
            break
    if ok:
        validated[idx] = (val, ok)
emit("| idx | dword VA | dword value | raw E8 sites | re-disasm confirmed call sites | E8-hit |")
emit("|---|---|---|---|---|---|")
for i,(va,b,v) in enumerate(dw):
    sites = targets.get(v, [])
    confirmed = validated.get(i, (None, []))[1]
    emit(f"| {i} | 0x{va:08x} | 0x{v:08x} | {len(sites)} | {len(confirmed)} | {'YES' if confirmed else 'NO'} |")
e8set = sorted(validated.keys())
emit(f"\nE8-hit dword indices (confirmed call sites exist): {e8set}; count={len(e8set)}")
emit(f"+0x40 idx16 in E8-hit set: {16 in e8set}")
emit(f"+8    idx2  in E8-hit set: {2 in e8set}")
emit(f"+8 dword 0x{p8[2]:08x} confirmed sites: {[hex(x) for x in validated.get(2,(None,[]))[1]] if 2 in validated else []}")
emit(f"+0x40 dword 0x{p40[2]:08x} confirmed sites: {[hex(x) for x in validated.get(16,(None,[]))[1]] if 16 in validated else []}")

# positive/negative controls
emit("\n## 3. positive and negative controls")
emit(f"positive 0x47af2a bytes: {read(0x47af2a,3).hex()}")
emit(f"positive 0x47af42 bytes: {read(0x47af42,3).hex()}")
for anchor in (0x7e1669, 0x7e166a):
    b = read(anchor,4)
    v = struct.unpack('<I', b)[0]
    emit(f"misanchor 0x{anchor:08x}: bytes={b.hex()} LE=0x{v:08x}")
    emit(f"  +8  at 0x{anchor+8:08x}: bytes={read(anchor+8,4).hex()} LE=0x{u32(anchor+8):08x}")
    emit(f"  +0x40 at 0x{anchor+0x40:08x}: bytes={read(anchor+0x40,4).hex()} LE=0x{u32(anchor+0x40):08x}")
    emit(f"  != correct +8 0x{p8[2]:08x}: {u32(anchor+8) != p8[2]}; != correct +0x40 0x{p40[2]:08x}: {u32(anchor+0x40) != p40[2]}")

def dis_window(start, size=0x80):
    return list(md.disasm(read(start,size), start))

def fmt_op(ins, op):
    if op.type == X86_OP_REG:
        return f"reg:{ins.reg_name(op.reg)}"
    if op.type == X86_OP_IMM:
        return f"imm:0x{op.imm:x}"
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base: parts.append(ins.reg_name(m.base))
        if m.index: parts.append(ins.reg_name(m.index))
        idx = f"[{'+'.join(parts)}]" if parts else "[]"
        return f"mem:{idx}+disp:0x{m.disp & 0xffffffff:x}(signed {m.disp})"
    return str(op.type)

WIN_START = 0x47af00
insns = dis_window(WIN_START, 0x80)
emit("\n## 4. disassembly window 0x47af00 (0x80 bytes, detail only this small window)")
for ins in insns:
    emit(f"0x{ins.address:08x}: {ins.bytes.hex():<20} {ins.mnemonic:<8} {ins.op_str}")
    if ins.mnemonic in ('mov','lea') and len(ins.operands) >= 2:
        dst, src = ins.operands[0], ins.operands[1]
        if dst.type == X86_OP_REG and src.type in (X86_OP_MEM, X86_OP_IMM):
            emit(f"    reg source detail: dst={fmt_op(ins,dst)} src={fmt_op(ins,src)}")
    if ins.mnemonic.startswith('call') and ins.operands and ins.operands[0].type == X86_OP_MEM:
        emit(f"    call operand detail: {fmt_op(ins,ins.operands[0])}")

emit("\n## 5. focused call instruction bytes and base-register provenance (within 0x40 bytes before call)")
by_addr = {i.address:i for i in insns}
call_results = {}
for call_addr, want_reg in ((0x47af2a,'eax'), (0x47af42,'edx')):
    ins = by_addr.get(call_addr)
    emit(f"\n0x{call_addr:08x}: bytes={ins.bytes.hex()} {ins.mnemonic} {ins.op_str}")
    op = ins.operands[0]
    emit(f"  operand: {fmt_op(ins,op)}")
    emit(f"  base register: {ins.reg_name(op.mem.base)}; disp=0x{op.mem.disp & 0xffffffff:x} (signed {op.mem.disp})")
    prov = []
    for x in insns:
        if ins.address - 0x40 <= x.address <= ins.address and len(x.operands) >= 2:
            d, s = x.operands[0], x.operands[1]
            if d.type == X86_OP_REG and ins.reg_name(d.reg) == want_reg and x.mnemonic in ('mov','lea') and s.type in (X86_OP_MEM, X86_OP_IMM):
                prov.append(x)
    for x in prov:
        emit(f"  prov 0x{x.address:08x}: {x.bytes.hex():<16} {x.mnemonic} {x.op_str} | src={fmt_op(x,x.operands[1])}")
    last = prov[-1] if prov else None
    emit(f"  last write before call: {'0x%08x'%last.address if last else None}")
    concrete = None
    if last:
        sf = fmt_op(last, last.operands[1])
        if last.mnemonic == 'lea' and sf.startswith('mem:[]+disp'):
            concrete = int(sf.split('0x')[1].split('(')[0],16)
        elif last.mnemonic == 'mov' and sf.startswith('imm:0x'):
            concrete = int(sf.split('0x')[1],16)
    emit(f"  concrete base parsed: {('0x%08x'%concrete) if concrete is not None else 'None (not statically resolved)'}")
    if concrete is not None:
        ea = (concrete + op.mem.disp) & 0xffffffff
        val = u32(ea)
        emit(f"  effective address: 0x{ea:08x}; dword=0x{val:08x}")
    else:
        emit(f"  source is {fmt_op(last,last.operands[1]) if last else 'none'} -> base is a runtime pointer, NOT statically 0x{base:08x}")
        emit("  indirect call target NOT statically resolvable to a fixed VA from this window")
        ea = val = None
    call_results[call_addr] = (ea,val)

ea40,val40 = call_results[0x47af2a]
ea08,val08 = call_results[0x47af42]

emit("\n## 6. offset arithmetic and equality")
emit("+0x40 = dword index 16 (base + 16*4 = 0x7e16a8); +8 = dword index 2 (base + 2*4 = 0x7e1670)")
def eqdesc(a,b):
    if a is None or b is None:
        return "不可判定（间接目标无法静态解析为固定 VA）"
    return f"相等(0x{a:08x})" if a==b else f"不相等(表项 0x{a:08x} vs 目标 0x{b:08x})"
emit(f"+0x40 content 0x{p40[2]:08x} vs 0x47af2a indirect target: {eqdesc(p40[2], val40)}")
emit(f"+8    content 0x{p8[2]:08x} vs 0x47af42 indirect target: {eqdesc(p8[2], val08)}")
emit(f"+0x40 VA 0x{p40[0]:08x} (idx16) in {len(e8set)}-item E8-hit set: {16 in e8set}")
emit(f"+8    VA 0x{p8[0]:08x} (idx2)  in {len(e8set)}-item E8-hit set: {2 in e8set}")
emit("base-register caveat: eax/edx both loaded from [esi] (esi=ecx at 0x47af13). "
     "Per task card this is NOT accepted as proof that the call base equals 0x7e1668.")

# supplementary observation only: bytes at the +8 target, no symbol upgrade
emit("\n### supplementary byte observation at 0x47ae10 (the +8 dword value), no symbol inference")
for ins in dis_window(0x47ae10, 0x40)[:12]:
    emit(f"0x{ins.address:08x}: {ins.bytes.hex():<20} {ins.mnemonic:<8} {ins.op_str}")
emit("NOTE: whether runtime [esi] holds 0x7e1668 is not statically proved here; do not upgrade.")

h1 = (val40 is not None and val08 is not None and p40[2] == val40 and p8[2] == val08)
emit("\n## 7. conclusion table")
emit("| hypothesis | support | remaining gap |")
emit("|---|---|---|")
if h1:
    emit("| H1 | 支持 | 仍需解释 [esi] 基址来源 |")
else:
    emit("| H1 | 不支持：两条 call 的间接目标均无法静态解析为固定 VA，故无法证明与两个表项 dword 精确相等 | 需可解析的基址来源及目标值相等证据 |")
    emit("| H2 | 保留：+0x40=idx16、+8=idx2 的算术对应成立；目标相等证据缺失（仅 +8 表值是已确认 E8 调用目标，+0x40 表值不是） | 需静态解析 [eax+0x40] / [edx+8] 的实际目标 |")
    emit("| H3 | 字节证据充分（20 dword、正反控、E8 命中集均已实测），『字节不足』义项不成立；仅在『无目标值相等证据』这一狭义条件下可条件性保留 | 同 H2 |")
emit("\n同表不同偏移静态共现: " + ("成立（精确值相等）" if h1 else "不成立（无精确值相等证据；只有算术索引对应与 +8 表值为 E8 调用目标的间接观察）"))
emit("\n符号升格: 未进行。全程仅使用 VA/字节/寄存器/disp，未推断符号名或类名。")

emit("\n## 8. metadata placeholders")
emit("- actual_rounds: <to be filled by main session>")
emit("- elapsed_seconds: <to be filled by main session>")
emit(f"- script_elapsed_seconds: {time.time()-START:.3f}")
emit("- OVERTIME: <to be filled by main session>")

open(OUT,'w').write("\n".join(lines) + "\n")
print(f"\n[EVIDENCE written] {OUT}")
