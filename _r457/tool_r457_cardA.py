#!/usr/bin/env python3
# R457 card A one-shot static evidence collector (hy4 execute).
import hashlib, os, re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM

BASE = "/home/t628/projects/ra2-campaign-forge"
EXE = BASE + "/ra2bench/gamemd.exe"
CARD = BASE + "/lead/next_re_20261117_r14/_cards/S457-R457-A.md"

def find_all(buf, pat):
    out = []
    i = 0
    while True:
        j = buf.find(pat, i)
        if j < 0:
            break
        out.append(j)
        i = j + 1
    return out

data = open(EXE, "rb").read()
print("=== 1 EXE / SECTION TABLE ===")
print("EXE_PATH", EXE)
print("EXE_SIZE", len(data))
print("EXE_SHA256", hashlib.sha256(data).hexdigest())
pe = pefile.PE(data=data, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
print("IMAGEBASE", hex(ib))
secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("latin1")
    va = ib + s.VirtualAddress
    vs, ro, rs, ch = s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics
    secs.append((nm, va, vs, ro, rs, ch))
    print("SEC", nm, "VA", hex(va), "VSIZE", hex(vs), "RAW", hex(ro), "RAWSIZE", hex(rs), "CH", hex(ch))

def va2off(va):
    for nm, v, vs, ro, rs, ch in secs:
        if v <= va < v + max(vs, rs):
            return ro + (va - v)
    return None

def off2va(off):
    for nm, v, vs, ro, rs, ch in secs:
        if ro <= off < ro + rs:
            return v + (off - ro)
    return None

t = [s for s in secs if s[0] == ".text"][0]
tva, tvs, tro, trs = t[1], t[2], t[3], t[4]
tb = data[tro:tro + trs]
print("TEXT_SHA256", hashlib.sha256(tb).hexdigest())
print("TEXT_VA", hex(tva), "TEXT_SIZE", hex(trs), "TEXT_RAW", hex(tro))
print("CARD_SHA256", hashlib.sha256(open(CARD, "rb").read()).hexdigest())

print()
print("=== 3 ANCHORS / COUNTS ===")
anchors = [
    ("8b4904", bytes.fromhex("8b4904"), [0x7CF980]),
    ("894a04", bytes.fromhex("894a04"), [0x7CF983]),
    ("8b4df0", bytes.fromhex("8b4df0"), [0x7CF986, 0x7CF97A]),
    ("8d0cf9", bytes.fromhex("8d0cf9"), [0x7CF989, 0x7CF97D]),
    ("895104", bytes.fromhex("895104"), [0x7CF98F]),
    ("895108", bytes.fromhex("895108"), [0x7CF995]),
    ("8b4a04", bytes.fromhex("8b4a04"), [0x7CF998]),
    ("3b4a08", bytes.fromhex("3b4a08"), [0x7CF99B]),
    ("8a4c0704", bytes.fromhex("8a4c0704"), [0x7CF9A0]),
    ("884c0704", bytes.fromhex("884c0704"), [0x7CF9AC]),
    ("0919", bytes.fromhex("0919"), [0x7CF9C4]),
    ("0918", bytes.fromhex("0918"), [0x7CF9D3]),
    ("095904", bytes.fromhex("095904"), [0x7CF9EA]),
    ("0938", bytes.fromhex("0938"), [0x7CF9FE]),
    ("891a", bytes.fromhex("891a"), [0x7CFA06]),
    ("ff08", bytes.fromhex("ff08"), [0x7CFA0C]),
]
for label, pat, addrs in anchors:
    pt = find_all(tb, pat)
    pi = find_all(data, pat)
    vts = [hex(off2va(tro + i)) for i in pt]
    vis = [(hex(off2va(i)) if off2va(i) is not None else "raw:" + hex(i)) for i in pi]
    probes = []
    for a in addrs:
        o = va2off(a)
        hit = (data[o:o + len(pat)] == pat) if o is not None else False
        o1 = va2off(a + 1)
        hit1 = (data[o1:o1 + len(pat)] == pat) if o1 is not None else False
        probes.append(hex(a) + "=" + str(hit) + ",plus1=" + str(hit1))
    print("ANCHOR", label, "text_n", len(pt), "img_n", len(pi),
          "text_vas", ",".join(vts), "img_vas", ",".join(vis),
          "probe", ";".join(probes))
for pl in ("deadbeef", "894f05"):
    p = bytes.fromhex(pl)
    print("CTRL", pl, "text_n", len(find_all(tb, p)), "img_n", len(find_all(data, p)))

mdD = Cs(CS_ARCH_X86, CS_MODE_32)
mdD.detail = True
mdP = Cs(CS_ARCH_X86, CS_MODE_32)
mdP.detail = False

def fmt(ins, detail=True):
    s = "%08x\t%s\t%s\t%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str)
    if detail:
        ds = []
        for op in ins.operands:
            if op.type == X86_OP_REG:
                ds.append("r:" + ins.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                m = op.mem
                sg = ins.reg_name(m.segment) if m.segment else ""
                b = ins.reg_name(m.base) if m.base else ""
                ix = ins.reg_name(m.index) if m.index else ""
                ds.append("m:[" + sg + ":" + b + "+" + ix + "*" + str(m.scale) + "+" + hex(m.disp) + "]")
            elif op.type == X86_OP_IMM:
                ds.append("i:" + hex(op.imm))
        s += "\tDET[" + ",".join(ds) + "]"
    return s

def dump(va, end, detail=True):
    o = va2off(va)
    if o is None:
        print("BADVA", hex(va))
        return
    md = mdD if detail else mdP
    for ins in md.disasm(data[o:o + (end - va)], va):
        print(fmt(ins, detail))

print()
print("=== 2a CONTEXT DISASM 0x7CF7C0..0x7CF980 (detail) ===")
dump(0x7CF7C0, 0x7CF980, True)
print()
print("=== 2b LOCAL DISASM 0x7CF980..0x7CFA10 (detail) ===")
dump(0x7CF980, 0x7CFA10, True)
print()
print("=== 2c TAIL DISASM 0x7CFA10..0x7CFB20 (plain) ===")
dump(0x7CFA10, 0x7CFB20, False)

print()
print("=== 4 CONTROL FLOW 0x7CF998..0x7CFB20 ===")
o = va2off(0x7CF998)
for ins in mdD.disasm(data[o:o + (0x7CFB20 - 0x7CF998)], 0x7CF998):
    if ins.mnemonic.startswith("j") or ins.mnemonic in ("call", "ret"):
        tgt = "-"
        if ins.operands and ins.operands[0].type == X86_OP_IMM:
            tgt = hex(ins.operands[0].imm)
        print("JUMP", hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str, "target", tgt)

print()
print("=== 5 DATA FLOW TRACE 0x7CF7C0..0x7CFA10 (watched tokens) ===")
tok = ["eax", "esi", "edi", "[ebp+8]", "[ebp+0xc]", "[ebp-0x10]", "[ebp-0xc]", "ebp + 8", "ebp + 0xc", "ebp - 0x10", "ebp - 0xc"]
o = va2off(0x7CF7C0)
for ins in mdD.disasm(data[o:o + (0x7CFA10 - 0x7CF7C0)], 0x7CF7C0):
    if any(x in ins.op_str for x in tok):
        print("TRACE", fmt(ins, True))

print()
print("=== 6 CALL SITE 0x7D1000..0x7D1030 (detail) ===")
o = va2off(0x7D1000)
for ins in mdD.disasm(data[o:o + 0x30], 0x7D1000):
    print(fmt(ins, True))
    if ins.mnemonic == "call":
        rel = int.from_bytes(ins.bytes[1:5], "little", signed=True)
        print("CALLREC", hex(ins.address), "rel32", hex(rel & 0xffffffff), "target", hex(ins.address + 5 + rel))
        print("CALLREC_capstone_operand", ins.op_str)
print()
print("=== 7 DIRECT E8 XREFS TO 0x7CF7E8 IN .text ===")
xrefs = []
for i in range(len(tb) - 4):
    if tb[i] == 0xE8:
        rel = int.from_bytes(tb[i + 1:i + 5], "little", signed=True)
        src = tva + i
        if src + 5 + rel == 0x7CF7E8:
            xrefs.append((hex(src), hex(rel & 0xffffffff)))
print("XREF_COUNT", len(xrefs))
for x in xrefs:
    print("XREF", x[0], "rel32", x[1])
print()
print("DONE")
