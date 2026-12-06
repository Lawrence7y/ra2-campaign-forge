#!/usr/bin/env python3
# R272 m15: fix of m13's read/write classification using capstone access bits ONLY
# (m13 conflated 4537 ctor write sites with 4475 read sites -> 9012).
# Reports: (a) read-only operand count for slot cells, (b) their unit/function census,
# (c) the true MAX distinct-units-per-function (which R271 stated as 1 function => 3 units).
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
SLOT={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    for i,s in enumerate(p[3].split(',')): SLOT[int(s,16)]=(int(p[0]), i)
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
R=[]; W=0; U=0
pos=TVA; n=0
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got,last=False,None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1
        for idx,op in enumerate(ins.operands):
            if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
            a=op.mem.disp & 0xffffffff
            if a not in SLOT: continue
            ac=op.access
            if ac is None: U+=1; continue
            if ac & 2 and not (ac&1) and idx==0: W+=1
            elif ac & 1: R.append((ins.address,a))
            else: U+=1
    if not got: pos+=1
    else: pos=last
print('# insns=%d slot operands: READ=%d WRITE=%d UNKNOWN(access None)=%d'%(n,len(R),W,U))
# ctor bodies
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
bodies=[]
for e in entries:
    end=e
    for ins in md.disasm(rd(e,0x400),e):
        end=ins.address+ins.size
        if ins.mnemonic=='ret': break
    bodies.append((e,end))
bodies.sort(); blo=[b[0] for b in bodies]
def in_body(a):
    k=bisect.bisect_right(blo,a)-1
    return k>=0 and bodies[k][0]<=a<bodies[k][1]
out=[r for r in R if not in_body(r[0])]
print('# READ operands=%d ; inside ctor body=%d ; outside=%d'%(len(R),len(R)-len(out),len(out)))
print('# outside: slots=%d units=%d of 252'%(len({a for _,a in out}), len({SLOT[a][0] for _,a in out})))
print('# POS slot 0x8a0798 outside reads=%d'%sum(1 for _,a in out if a==0x8a0798))
# per-slot outside read counts top8
c=collections.Counter(a for _,a in out)
print('# top slots by outside reads:', [(hex(a),c[a],SLOT[a][0],SLOT[a][1]) for a,_ in c.most_common(8)])
# sites in the 0x42c290 neighbourhood with read classification
nb=[(s,a) for s,a in out if 0x42c000<=s<0x42e000]
print('# outside reads in [0x42c000,0x42e000): %d'%len(nb))
for s,a in nb[:12]: print('   %08x -> %08x unit=%d pos=%d'%(s,a,SLOT[a][0],SLOT[a][1]))
