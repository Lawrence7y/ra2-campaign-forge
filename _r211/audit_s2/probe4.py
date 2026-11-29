# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B, SECS, cstr
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=False
def aw(va):
    o=r2o(va); return 0 if o is None else struct.unpack_from('<I',RAW,o)[0]
def dis(lo,hi):
    o=r2o(lo); return [] if o is None else [(a,sz,m,op) for a,sz,m,op in md.disasm_lite(RAW[o:o+(hi-lo)],lo)]
def nm(va):
    v=aw(va)
    if v==0: return 'NULL'
    if v&0x80000000: return 'ord#%d'%(v&0xffff)
    return cstr(B['.text']['va']+((v&0x7fffffff)))  and cstr(0x400000+(v&0x7fffffff)+2).decode('latin1')

print('== C6 FULL 0x7b86b0..0x7b8724 (33 insns) ==')
for a,sz,m,op in dis(0x7b86b0,0x7b8724):
    print('   %08x  %-8s %s' % (a,m,op))
print('  IAT names: 7e11e0=%s 7e11f0=%s 7e11dc=%s' % (nm(0x7e11e0), nm(0x7e11f0), nm(0x7e11dc)))

print('\n== C9 site-2 alignment search 0x6bec50..0x6becd8 ==')
for start in range(0x6bec8c, 0x6bec9a):
    ins = dis(start, 0x6becba)
    ok = ins and ins[-1][0]+ins[-1][1]==0x6becba
    print('  from %08x: n=%d end=%s %s' % (start, len(ins), ('%08x'%(ins[-1][0]+ins[-1][1])) if ins else '-', 'ALIGNED' if ok else ''))
    if ok:
        for a,sz,m,op in ins[-6:]: print('       %08x  %-8s %s' % (a,m,op))
print('  tail 0x6becb0..0x6becd0:')
for a,sz,m,op in dis(0x6becb0,0x6becd0): print('     %08x  %-8s %s' % (a,m,op))
print('  OLEAUT32 #34 slot = 0x7e1384 -> %s ; call sites of [0x7e1384] in 0x6be1c0..0x6bec49:' % nm(0x7e1384))
for a,sz,m,op in dis(0x6be1c0,0x6bec49):
    if '0x7e1384' in op: print('     %08x  %-8s %s' % (a,m,op))

print('\n== C8 full-FILE LE search for dword 0x89a29c (includes headers/slack) ==')
nd=struct.pack('<I',0x89a29c); p=0; n=0
while True:
    q=RAW.find(nd,p)
    if q<0: break
    va=None
    for s in SECS:
        if s['rawptr']<=q<s['rawptr']+s['rawsize']: va=s['va']+(q-s['rawptr'])
    print('   off=%06x va=%s sec=%s' % (q, ('%08x'%va) if va else 'no-section', sec_of(va) if va else '-'))
    n+=1; p=q+1
print('   file_wide_total=%d' % n)

print('\n== C3 numeric range check ==')
print('   call1 args: lo=0x815da8 hi=0x815dbc -> (hi-lo)/4 = %d elements, first=%08x last(hi-4)=%08x' % ((0x815dbc-0x815da8)//4, aw(0x815da8), aw(0x815dbc-4)))
print('   call2 args: lo=0x812000 hi=0x815da4 -> (hi-lo)/4 = %d elements, last(hi-4)=%08x' % ((0x815da4-0x812000)//4, aw(0x815da4-4)))
print('   slot dump 0x815da8..0x815dc0:', ['%08x'%aw(a) for a in range(0x815da8,0x815dc0,4)])
print('   non-null entries in [0x812000,0x815da4): %d' % sum(1 for a in range(0x812000,0x815da4,4) if aw(a)))

print('\n== C10 iter count ==')
print('   (0x87c1d0-0x87bf50)/0x20 = %d ; last stored = %08x ; bound=%08x ; [0x87c1b0]=%08x' %
      ((0x87c1d0-0x87bf50)//0x20, 0x87bf50+0x20*(((0x87c1d0-0x87bf50)//0x20)-1), 0x87c1d0, aw(0x87c1b0)))
print('   alloc fn 0x7d3374 head:')
for a,sz,m,op in dis(0x7d3374,0x7d33a0)[:8]: print('     %08x  %-8s %s' % (a,m,op))
print('   error fn 0x7cd917 head:')
for a,sz,m,op in dis(0x7cd917,0x7cd940)[:6]: print('     %08x  %-8s %s' % (a,m,op))

print('\n== C4 extra: any other ret inside those 4 bodies? ==')
for ent,ln in ((0x7c979c,47),(0x7cb33d,168),(0x7d386a,28),(0x7d9fac,17),(0x7b86b0,116)):
    ins=dis(ent,ent+ln)
    print('   %08x len=%d insns=%d rets=%s' % (ent, ln, len(ins), [('%08x'%a) for a,s,m,o in ins if m.startswith('ret')]))
