#!/usr/bin/env python3
# R272 m13: ROOT CAUSE of R271's "single function reading 3 units / 6 slots = 0x42c290".
# m12 proved 0x42c290..0x42c8ed contains ZERO unit-slot operands. So the attribution was
# wrong. Test hypothesis H: the slots actually read by 0x42d2d8/0x42d313/0x42d3a5/0x42d3df
# (m7_sites rows carrying unit:pos tags) belong to the NEXT function, and R271 assigned
# them to 0x42c290 because its enclosing-function lookup used a start list without a start
# between 0x42c290 and 0x42d2d8.
# Method: build a defensible function-start set = {ctor entries} U {direct call/jmp targets}
# U {addresses right after int3/nop padding runs}, then map every slot-read site to the
# nearest preceding start that actually reaches it by linear disassembly.
import struct, collections, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
ts=[s for s in secs if s[0]=='.text'][0]
TVA,TRAW,TRS=ts[1],ts[4],ts[3]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''
SLOTS=set(); UNIT_OF={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    ui=int(p[0])
    for s in p[3].split(','):
        a=int(s,16); SLOTS.add(a); UNIT_OF[a]=ui
entries=set(struct.unpack('<3944I', rd(0x812004,3944*4)))

mdd=Cs(CS_ARCH_X86,CS_MODE_32)
starts=set(entries)
pos=TVA; n=0; reads=[]   # reads = (site, slot)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
while pos < TVA+TRS:
    blob=D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got,last=False,None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==2:
            starts.add(ins.operands[0].imm & 0xffffffff)
        for op in ins.operands:
            if op.type==3 and op.mem.base==0 and op.mem.index==0:
                a=op.mem.disp & 0xffffffff
                if a in SLOTS: reads.append((ins.address,a))
    if not got: pos+=1
    else: pos=last
print('# scan insns=%d slot-read sites=%d distinct slots=%d'%(n,len(reads),len(set(a for _,a in reads))))
# padding-derived starts
raw=D[TRAW:TRAW+TRS]
i=0
while i < len(raw)-3:
    if raw[i]==0xcc and raw[i+1]==0xcc:
        j=i
        while j<len(raw) and raw[j]==0xcc: j+=1
        starts.add(TVA+j); i=j
    else: i+=1
starts={s for s in starts if TVA<=s<TVA+TRS}
print('# function-start candidates=%d'%len(starts))
sl=sorted(starts)
def owner(site):
    k=bisect.bisect_right(sl,site)-1
    # walk back at most 4 candidates until one linearly reaches the site
    for t in range(k, max(-1,k-4), -1):
        st=sl[t]
        if site-st > 0x8000: break
        for ins in md.disasm(rd(st, site-st+16), st):
            if ins.address==site: return st
            if ins.address>site: break
    return None
own=collections.defaultdict(list)
for site,slot in reads:
    own[owner(site)].append((site,slot))
print('# sites with owner found: %d / %d'%(sum(len(v) for v in own.values()), len(reads)))
agg=[]
for st,vs in own.items():
    if st is None: continue
    us={UNIT_OF[s] for _,s in vs}
    agg.append((len(us), len(vs), st, sorted(us)))
agg.sort(reverse=True)
print('# TOP functions by distinct units read:')
for u,ns,st,us in agg[:8]:
    print('   fn %08x units=%2d sites=%3d %s'%(st,u,ns,us[:8]))
print('# functions reading >=3 distinct units: %d'%sum(1 for u,_,_,_ in agg if u>=3))
# H test: which function contains 0x42d2d8..
for probe in (0x42d2d8,0x42d313,0x42d3a5,0x42d3df,0x42c2e9):
    k=bisect.bisect_right(sl,probe)-1
    print('   site %08x nearest start %08x (reach ok: %s)'%(probe, sl[k], owner(probe)==sl[k]))
# which units are read at 0x42d2xx block
print('# slots read in [0x42d200,0x42d500):')
for site,slot in reads:
    if 0x42d200<=site<0x42d500:
        print('   %08x -> slot %08x unit %d pos %d'%(site,slot,UNIT_OF[slot],
              sorted(STRUCT for STRUCT in [] ) and 0 or 0))
