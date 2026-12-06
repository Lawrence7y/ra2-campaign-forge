#!/usr/bin/env python3
# R271 m16: rule-D verification of audit remarks + a self-caught defect in my own m7 scan.
# (1) instruction counts for 0x7cbed3 (audit says 12) and 0x7cbdaf (11)
# (2) slot 0x8b4098: is the external write at 0x4e44ae real?
# (3) SELF-FLAW: does my resumable chunked scan MISS absolute memory operands?
#     0x4e44a4 = mov [0x8b408c],eax and 0x4e44ae = mov [0x8b4098],eax are adjacent.
#     m7_sites.tsv must contain both. If 0x8b408c is missing, coverage is NOT proven.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
data = open(SAMPLE, 'rb').read()
tb, tva = secs[0][4], secs[0][1]
def off(va): return tb + (va - tva)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
def dis(va, n):
    return list(md.disasm(data[off(va):off(va)+n], va))

print('--- (1) instruction counts ---')
b = dis(0x7cbed3, 0x60)
n = 0
for i in b:
    n += 1
    if i.mnemonic.startswith('ret'):
        break
print('  0x7cbed3 body insns =', n, '(audit says 12)')
b = dis(0x7cbdaf, 0x80)
n = 0; last = None
for i in b:
    n += 1; last = i.address + i.size
    if i.mnemonic.startswith('ret'):
        break
print('  0x7cbdaf body insns =', n, 'last byte =', hex(last), '(audit says 11)')

print('--- (2) 0x4e44ae write to 0x8b4098 ---')
ctx = dis(0x4e44a0, 0x20)
for i in ctx:
    print('   %x %s %s' % (i.address, i.mnemonic, i.op_str))

print('--- (3) SELF-FLAW test: is 0x8b408c (written at 0x4e44a4) in m7_sites.tsv? ---')
have = set(); have_slots = set()
for line in open(BASE + '/_r271/m7_sites.tsv'):
    a, d, rw, en, mp = line.rstrip('\n').split('\t')
    have.add(int(a, 16)); have_slots.add(int(d, 16))
print('  m7 has site 0x4e44a4 ?', 0x4e44a4 in have)
print('  m7 has site 0x4e44ae ?', 0x4e44ae in have)
print('  m7 has slot 0x8b408c ?', 0x8b408c in have_slots)
print('  m7 has slot 0x8b4098 ?', 0x8b4098 in have_slots)

print('--- (3b) how many absolute .data operands are MISSED by m7? ---')
# ground truth: instruction-aligned linear sweep from every known function start is
# what m7 claimed. Instead do an exhaustive check on a 4KB window around 0x4e44a0
gt = []
pos = 0x4e43ba
for i in md.disasm(data[off(pos):off(pos)+0x2000], pos):
    for k, o in enumerate(i.operands):
        if o.type == X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
            d = o.mem.disp & 0xffffffff
            if 0x812000 <= d < 0xc00000:
                gt.append((i.address, d, i.mnemonic, i.op_str))
print('  ground-truth abs .data operands in 0x4e43ba+0x2000 window:', len(gt))
miss = [g for g in gt if g[0] not in have]
print('  of which MISSED by m7:', len(miss))
for g in miss[:10]:
    print('    MISS %x slot=%x %s %s' % g)
