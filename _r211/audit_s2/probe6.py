# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, r2o, sec_of, B
import capstone, pefile
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail=False
def dis(lo,hi):
    o=r2o(lo); return [] if o is None else [(a,sz,m,op) for a,sz,m,op in md.disasm_lite(RAW[o:o+(hi-lo)],lo)]
def dump(lo,hi,tag):
    print('-- %s' % tag)
    for a,sz,m,op in dis(lo,hi): print('   %08x  %-8s %s' % (a,m,op))

print('== Y1: why pefile ord-count=3 (ordlookup substitution) ==')
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe',fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll=e.dll.decode('latin1')
    if dll.lower().startswith(('oleaut','wsock','xyr','dsound','comctl')):
        print('  %-14s sample: %s' % (dll, [(x.address and hex(x.address), x.name, x.ordinal) for x in e.imports[:3]]))
# manual: count LUT entries with high bit set, per descriptor
o=r2o(0x400000+struct.unpack_from('<I',RAW,struct.unpack_from('<I',RAW,0x3c)[0]+24+96+8)[0])
def aw(va):
    oo=r2o(va); return 0 if oo is None else struct.unpack_from('<I',RAW,oo)[0]
print('  manual ordinal thunks (LUT high-bit) count:')
tot=0
i=0
while True:
    oft,tds,fwd,nm,ft=struct.unpack_from('<IIIII',RAW,o+20*i)
    if oft==0 and nm==0 and ft==0: break
    lut=oft or ft; n=0; nord=0
    while True:
        th=aw(0x400000+lut+4*n)
        if th==0: break
        if th&0x80000000: nord+=1
        n+=1
    if nord: print('     desc[%d] n=%d ord=%d' % (i,n,nord)); tot+=nord
    i+=1
print('     total_ordinals=%d' % tot)

print('\n== Y2: 0x6bd83d pointer-to-0x6be1c0 context ==')
dump(0x6bd820, 0x6bd860, '0x6bd820')
print('   raw dword at 0x6bd83d = %08x (misaligned ptr into code region)' % struct.unpack_from('<I',RAW,r2o(0x6bd83d))[0] if r2o(0x6bd83d) else 'None')

print('\n== Y3: C7 range raw 0xC3/0xC2 byte census ==')
t=B['.text']; base=t['va']; buf=RAW[t['rawptr']:t['rawptr']+t['rawsize']]
lo,hi=0x6be1c0,0x6bec49
sub=buf[lo-base:hi-base]
print('   len=%d  raw C3=%d  raw C2=%d' % (len(sub), sub.count(b'\xc3'), sub.count(b'\xc2')))
print('   C3 offsets:', ['%08x'%(lo+i) for i,c in enumerate(sub) if c==0xc3][:20])

print('\n== Y4: 0x7cd917 body reachability (does it return?) ==')
ins = dis(0x7cd917, 0x7cd990)
print('   insns=%d  rets=%s  tail=%08x %s %s' % (len(ins), [('%08x'%a) for a,s,m,o in ins if m.startswith('ret')],
      ins[-1][0], ins[-1][2], ins[-1][3]) if ins else 'no')

print('\n== Y5: 0x6bed40..0x6bed60 (only rel32 caller of 0x6be1c0) ==')
dump(0x6bed38, 0x6bed68, '0x6bed38')

print('\n== Y6: 0x7d9fa8 target / 0x7dc1c2 head ==')
dump(0x7dc1c2, 0x7dc1dc, '0x7dc1c2')
dump(0x7d9fa6, 0x7d9fac, '0x7d9fa6')
