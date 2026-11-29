# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=False
def dis(lo,hi):
    o=r2o(lo); return [] if o is None else [(a,sz,m,op) for a,sz,m,op in md.disasm_lite(RAW[o:o+(hi-lo)],lo)]
def dump(lo,hi,tag):
    print('-- %s' % tag)
    for a,sz,m,op in dis(lo,hi): print('   %08x  %-8s %s' % (a,m,op))

print('== Z1: 0x7cd917 full body (does it return?) ==')
ins = dis(0x7cd917, 0x7cd9a0)
print('   n=%d' % len(ins))
for a,sz,m,op in ins: print('   %08x  %-8s %s' % (a,m,op))
print('   callees:', sorted({op for a,sz,m,op in ins if m.startswith('call')}))

print('\n== Z2: C7 boundary 0x6bebf0..0x6bec60 (aligned check) ==')
for start in (0x6bec00, 0x6bec10, 0x6bec20, 0x6bec30, 0x6bec40):
    ins = dis(start, 0x6bec60)
    print('   from %08x: %s' % (start, [(('%08x'%a), m, op) for a,sz,m,op in ins[:6]]))

print('\n== Z3: raw hex 0x6bec28..0x6bec60 ==')
o=r2o(0x6bec28)
print('   ', RAW[o:o+0x38].hex(' '))
print('   disasm from 0x6bec44:');
for a,sz,m,op in dis(0x6bec44, 0x6bec60): print('     %08x %-8s %s' % (a,m,op))

print('\n== Z4: locate the 25 raw C3 bytes inside C7 range relative to linear decode ==')
ins = dis(0x6be1c0, 0x6bec49)
cov = {}
for a,sz,m,op in ins:
    for k in range(sz): cov[a+k] = (a, 0 if k==0 else 'operand')
t=B['.text']; base=t['va']; buf=RAW[t['rawptr']:t['rawptr']+t['rawsize']]
sub=buf[0x6be1c0-base:0x6bec49-base]
bad=[]
for i,c in enumerate(sub):
    if c==0xc3:
        va=0x6be1c0+i
        bad.append((va, cov.get(va)))
print('   25 C3 sites -> (va, decoded-as):')
for va, d in bad: print('     %08x %s' % (va, d))
print('\n== Z5: same for C2 (ret imm16) bytes ==')
for i,c in enumerate(sub):
    if c==0xc2:
        va=0x6be1c0+i; print('     %08x %s' % (va, cov.get(va)))

print('\n== Z6: does C7 contain a jmp-table / data blob? check for 0x89a29c/other tables ==')
print('   linear decode coverage gaps:', len(sub) - len(cov), 'bytes uncovered of', len(sub))

print('\n== Z7: what calls 0x7cd917 ? (rel32 scan .text, first 5) ==')
buf2=RAW[t['rawptr']:t['rawptr']+t['rawsize']]; base2=t['va']
hits=[]
for i in range(len(buf2)-4):
    if buf2[i]==0xe8:
        tg=base2+i+5+struct.unpack_from('<i',buf2,i+1)[0]
        if tg==0x7cd917: hits.append(base2+i)
print('   E8 -> 0x7cd917 :', [hex(x) for x in hits][:10], 'total=%d' % len(hits))
print('\n== Z8: 0x7d3374 allocator: full body? (is it malloc-like returning NULL) ==')
for a,sz,m,op in dis(0x7d3374, 0x7d33c0): print('   %08x %-8s %s' % (a,m,op))
