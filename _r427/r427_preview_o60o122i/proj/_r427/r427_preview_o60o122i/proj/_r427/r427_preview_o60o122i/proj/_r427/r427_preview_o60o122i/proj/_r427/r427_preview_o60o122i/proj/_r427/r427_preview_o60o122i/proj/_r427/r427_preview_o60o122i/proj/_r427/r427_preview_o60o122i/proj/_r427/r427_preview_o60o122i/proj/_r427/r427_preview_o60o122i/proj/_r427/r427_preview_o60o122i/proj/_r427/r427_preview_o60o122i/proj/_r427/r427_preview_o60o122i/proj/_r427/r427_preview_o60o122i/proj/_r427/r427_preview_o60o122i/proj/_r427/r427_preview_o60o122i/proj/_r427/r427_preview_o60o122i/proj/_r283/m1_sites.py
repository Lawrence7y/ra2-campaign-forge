#!/usr/bin/env python3
# R283 main m1: function boundaries around the three IFlyControl (0x7e2250) install sites
# and the guards that dominate each store. Uses capstone detail ONLY on the three small regions.
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TB, TVS, TRAW, TRSZ = 0x401000, 0x3df38d, 0x1000, 0x3e0000

def read(va, n):
    o = sec_of(va)[1]
    if o is None: return None
    return B[o:o+n]

def dis_len(va, maxsz=2048):
    """decode linearly from va; return (insns, total_len) stopping at first ret/retn/jmp-out heuristic"""
    b = read(va, maxsz)
    if b is None: return [], 0
    out = []
    for ins in md.disasm(b, va):
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        if len(out) > 400: break
    return out, (out[-1].address + out[-1].size - va if out else 0)

# --- function start backtrack: prologue patterns 55 8b ec / 55 89 e5 / 83 ec / 6a ?? 68 / 56 57 ...
def find_start(va, back=0x400):
    """scan backwards for byte pattern that looks like a function prologue AND
       is preceded by ret/retn/int3/padding; returns candidate list (nearest first)."""
    lo = va - back
    base = sec_of(lo)[1]
    if base is None: lo = TB; base = sec_of(TB)[1]
    buf = B[base: sec_of(va)[1]]
    cands = []
    for i in range(len(buf)-12, -1, -1):
        addr = lo + i
        raw = buf[i:i+12]
        ok = False
        if raw[:3] == b'\x55\x8b\xec': ok = True
        elif raw[:3] == b'\x55\x89\xe5': ok = True
        elif raw[:2] == b'\x6a' and raw[2:3] == b'\x68': ok = True
        elif raw[:3] == b'\x83\xec' or raw[:4] == b'\x81\xec': ok = True
        elif raw[:1] == b'\x8b' and raw[1:2] == b'\xff' and raw[2:3] in (b'\x55', b'\x56', b'\x57'): ok = True
        if not ok: continue
        # require previous byte be a terminator / padding
        if i >= 1:
            prev = buf[i-1]
            if prev not in (0xc3, 0xc2, 0xcc, 0x90, 0xc9, 0xcb, 0x00):
                # also accept prev being end of ret n (c2 xx xx) - check two back
                if not (i >= 2 and buf[i-2] == 0xc2):
                    continue
        cands.append(addr)
        if len(cands) >= 6: break
    return cands

def guards(func_start, site):
    """decode from func_start to site, collect cmp/test and jcc, report block membership."""
    n = site - func_start + 16
    b = read(func_start, n)
    if b is None: return None
    insns = []
    for ins in md.disasm(b, func_start):
        insns.append(ins)
        if ins.address > site: break
    cmps, jccs, idx = [], [], None
    for k, ins in enumerate(insns):
        m = ins.mnemonic
        if m in ('cmp','test'):
            ops = []
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    ops.append('MEM[%s+0x%x]' % (ins.reg_name(op.mem.base), op.mem.disp) if op.mem.base else 'MEM[0x%x]'%op.mem.disp)
                elif op.type == X86_OP_IMM: ops.append('IMM0x%x' % op.imm)
                elif op.type == X86_OP_REG: ops.append('REG' + ins.reg_name(op.reg))
            cmps.append((ins.address, ins.bytes.hex(), m, ' '.join(ops)))
        if m.startswith('j') and m != 'jmp':
            jccs.append((ins.address, ins.bytes.hex(), m, '0x%x' % ins.operands[0].imm))
        if ins.address == site: idx = k
    return cmps, jccs, insns, idx

SITES = [0x413da2, 0x4140a4, 0x41b4fb]
print('=== M1: IFlyControl (0x7e2250) install sites ===')
for s in SITES:
    raw = read(s, 10)
    print('\nSITE 0x%x bytes=%s' % (s, raw.hex(' ')))
    # decode the instruction covering s exactly
    pre = read(s-1, 12)
    starts = find_start(s)
    print('  prologue candidates: %s' % [hex(x) for x in starts])
    for fs in starts[:3]:
        g = guards(fs, s)
        if not g: continue
        cmps, jccs, insns, idx = g
        nins = len([i for i in insns if i.address <= s])
        print('  func 0x%x: insns_to_site=%d  cmps=%d jccs=%d' % (fs, nins, len(cmps), len(jccs)))
        for c in cmps[:12]: print('    cmp 0x%x %-14s %s %s' % (c[0], c[1], c[2], c[3]))
        for j in jccs[:14]: print('    jcc 0x%x %-14s %s %s' % (j[0], j[1], j[2], j[3]))
        # last jcc before site
        before = [j for j in jccs if j[0] < s]
        if before:
            print('    last jcc before site: 0x%x %s %s (delta %d)' % (before[-1][0], before[-1][2], before[-1][3], s-before[-1][0]))
        break
