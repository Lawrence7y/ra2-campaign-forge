#!/usr/bin/env python3
# R283 main m2: anchored-decode function start finder (R282 technique) + guard extraction.
# For a site S, walk candidate starts backwards; a candidate is valid iff linear decoding from it
# lands exactly on S (instruction boundary), and the byte run to S contains no 'ret' before S.
import sys, struct, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]

def read(va, n):
    o = sec_of(va)[1]
    return None if o is None else B[o:o+n]

PROTO = [(b'\x55\x8b\xec', 3), (b'\x55\x89\xe5', 3), (b'\x6a', 2), (b'\x83\xec', 2),
         (b'\x81\xec', 2), (b'\x53', 1), (b'\x56', 1), (b'\x57', 1), (b'\x8b\xff', 2)]

def anchored_start(site, maxback=0x600):
    """Return list of (start, ninstr) candidates where decode lands exactly on site."""
    cands = []
    lo = max(TB, site - maxback)
    for cand in range(site-1, lo-1, -1):
        off = cand - TB
        chunk = TEXT[off: off + (site-cand) + 16]
        insns = []
        ok = False
        for ins in md.disasm(chunk, cand):
            if ins.address == site:
                ok = True; break
            if ins.address > site: break
            insns.append(ins)
            if ins.mnemonic.startswith('ret'): break
        if ok and insns:
            cands.append((cand, len(insns)))
    return cands

def is_prologue(va):
    b = read(va, 4)
    if b is None: return False
    for p, n in PROTO:
        if b[:n] == p: return True
    return False

def guards(func_start, site):
    n = site - func_start + 32
    b = read(func_start, n)
    insns = []
    for ins in md.disasm(b, func_start):
        insns.append(ins)
        if ins.address > site: break
    cmps, jccs = [], []
    for ins in insns:
        m = ins.mnemonic
        if m in ('cmp', 'test'):
            ops = []
            for op in ins.operands:
                if op.type == X86_OP_MEM:
                    bs = ins.reg_name(op.mem.base) if op.mem.base else ''
                    ops.append('MEM[%s+0x%x]' % (bs, op.mem.disp & 0xffffffff))
                elif op.type == X86_OP_IMM: ops.append('IMM0x%x' % op.imm)
                elif op.type == X86_OP_REG: ops.append('REG:' + ins.reg_name(op.reg))
            cmps.append((ins.address, ins.bytes.hex(), m + ' ' + ' '.join(ops)))
        if m != 'jmp' and m.startswith('j') and ins.operands and ins.operands[-1].type == X86_OP_IMM:
            jccs.append((ins.address, ins.bytes.hex(), m, ins.operands[-1].imm))
    return insns, cmps, jccs

SITES = [0x413da2, 0x4140a4, 0x41b4fb]
print('=== M2: anchored function-start resolution for IFlyControl install sites ===')
out = {}
for s in SITES:
    cands = anchored_start(s)
    print('\nSITE 0x%x bytes=%s' % (s, read(s,10).hex(' ')))
    print('  anchored candidates: %d  [first 8: %s]' % (len(cands), [(hex(a), n) for a, n in cands[:8]]))
    # valid function start = largest candidate that is a prologue
    pick = None
    for a, n in cands:
        if is_prologue(a):
            pick = (a, n); break
    if not pick and cands:
        pick = cands[0]
    print('  PICKED start 0x%x (%s)  insns_to_site=%d' % (pick[0], 'prologue' if is_prologue(pick[0]) else 'fallback-largest', pick[1]))
    insns, cmps, jccs = guards(pick[0], s)
    upto = [i for i in insns if i.address <= s]
    print('  insns_to_site=%d total_len_to_site=%d' % (len(upto), s - pick[0]))
    print('  cmps=%d jccs=%d' % (len(cmps), len(jccs)))
    for c in cmps: print('    CMP 0x%x  %-16s %s' % c)
    for j in jccs: print('    JCC 0x%x  %-16s %s 0x%x' % j)
    out[s] = pick[0]
print('\nRESULT mapping site->funcstart:', {hex(k): hex(v) for k, v in out.items()})
print('distinct func starts:', len(set(out.values())))
