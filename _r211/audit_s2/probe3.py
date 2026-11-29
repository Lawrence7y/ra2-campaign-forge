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
def dump(lo,hi,tag):
    print('-- %s' % tag)
    for a,sz,m,op in dis(lo,hi): print('   %08x  %-8s %s' % (a,m,op))

pe=struct.unpack_from('<I',RAW,0x3c)[0]; IB=struct.unpack_from('<I',RAW,pe+24+28)[0]
imp_rva,imp_sz=struct.unpack_from('<II',RAW,pe+24+96+8)
o=r2o(IB+imp_rva)
print('== C1 detail: per-descriptor IAT slot VAs (file order) ==')
descs=[]; i=0
while True:
    oft,tds,fwd,nm,ft=struct.unpack_from('<IIIII',RAW,o+20*i)
    if oft==0 and nm==0 and ft==0: break
    descs.append((oft,nm,ft)); i+=1
tot=0; orda=0
for k,(oft,nm,ft) in enumerate(descs):
    dll=cstr(IB+nm).decode('latin1'); lut=oft or ft; n=0; nord=0; names=[]
    while True:
        th=aw(IB+lut+4*n)
        if th==0: break
        if th&0x80000000: names.append('#%d'%(th&0xffff)); nord+=1
        else: names.append(cstr(IB+(th&0x7fffffff)+2).decode('latin1'))
        n+=1
    tot+=n; orda+=nord
    print('  [%2d] %-12s IAT %08x..%08x  n=%3d ord=%2d  first=%s last=%s' %
          (k, dll, IB+ft, IB+ft+4*n-4, n, nord, names[0], names[-1]))
    if dll.lower().startswith('oleaut'): print('       all OLEAUT32:', names)
print('  SUM slots=%d ordinals=%d descs=%d terminator_idx=%d' % (tot,orda,len(descs),i))

print('\n== C2 independent: name string read from each slot dword ==')
for va in (0x7e1144,0x7e11c8,0x7e11cc,0x7e15d8,0x7e15d0,0x7e15dc,0x7e11e0,
           0x7e11dc,0x7e11f0,0x7e1224,0x7e1214,0x7e1240,0x7e1384):
    v=aw(va); nm='?'
    if v and not (v&0x80000000):
        try: nm=cstr(IB+(v&0x7fffffff)+2).decode('latin1')
        except Exception: nm='ERR'
    print('  [%08x]=%08x hint=%d name=%s' % (va, v, 0 if not v else struct.unpack_from('<H',RAW,r2o(IB+(v&0x7fffffff)))[0], nm))

print('\n== C6 full body 0x7b86b0..0x7b8724 ==')
dump(0x7b86b0,0x7b8724,'0x7b86b0')
print('  IAT: [0x7e11e0]=%s  [0x7e11f0]=%s  [0x7e11dc]=%s' %
      tuple(cstr(IB+(aw(x)&0x7fffffff)+2).decode('latin1') if aw(x) else 'ord' for x in (0x7e11e0,0x7e11f0,0x7e11dc)))

print('\n== C9 second site aligned 0x6bec86..0x6becdc ==')
dump(0x6bec86,0x6becdc,'0x6bec86')
print('  [0x840a74] sec=%s  [0x7e1384] name-> %s' % (sec_of(0x840a74),
       cstr(IB+(aw(0x7e1384)&0x7fffffff)+2).decode('latin1') if aw(0x7e1384) else 'ordinal'))

print('\n== C8 full-file dword 0x89a29c (headers+slack included) ==')
nd=struct.pack('<I',0x89a29c); hits=[]
p=0
while True:
    q=RAW.find(nd,p)
    if q<0: break
    hits.append(q); p=q+1
print('  file_wide_hits=%d' % len(hits))
for q in hits:
    va=None
    for s in SECS:
        if s['rawptr']<=q<s['rawptr']+s['rawsize']: va=s['va']+(q-s['rawptr'])
    print('   off=%06x  va=%s  sec=%s' % (q, ('%08x'%va) if va else 'NOT-IN-SECTION', sec_of(va) if va else '-'))

print('\n== C3 cross-check: what is at 0x812000..0x815da4 & 0x815da8..0x815dbc ==')
for a in (0x812000,0x812004,0x815da4,0x815da8,0x815dac,0x815db0,0x815db4,0x815db8,0x815dbc):
    print('   [%08x]=%08x sec=%s' % (a, aw(a), sec_of(a)))
print('   .data span: va=%08x hi_file=%08x  (0x815da4 in-file: %s)' % (B['.data']['va'], B['.data']['hi_file'], r2o(0x815da4) is not None))
