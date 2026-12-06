# -*- coding: utf-8 -*-
# 严格全 .text 线性扫描（可续、分块、lite），统计直接 call 站点
import pefile,struct
from collections import defaultdict
from capstone import *
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
data=open('ra2bench/gamemd.exe','rb').read()
secs=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData,s.Name.decode().rstrip('\0')) for s in pe.sections]
def r2o(va):
    for v,vs,pr,rs,n in secs:
        if v<=va<v+rs: return pr+(va-v)
TV,TEND=0x401000,0x401000+0x3df38d
TR=r2o(TV)
md=Cs(CS_ARCH_X86,CS_MODE_32)
TARGETS={0x4cad50:'tan',0x4cade0:'angletab',0x7c5f00:'ftol',0x4cac40:'sqrt',0x7c8fb0:'?'}
sites=defaultdict(list); nin=0; invalid=0
pos=0
while pos < TEND-TV:
    base=TV+pos
    ln=min(0x10000,TEND-TV-pos)
    chunk=data[TR+pos:TR+pos+ln]
    last=0
    for a,sz,mn,ops in md.disasm_lite(chunk, base):
        nin+=1; last=a-base+sz
        if mn=='call' and ops[:2]=='0x':
            try: t=int(ops,16)
            except: continue
            if t in TARGETS: sites[t].append(a)
    if last==0:
        invalid+=1; pos+=1
    else: pos+=last
print("insns=%d invalid-resyncs=%d text-len=%d"%(nin,invalid,TEND-TV))
for t,name in TARGETS.items():
    v=sites.get(t,[])
    print("call 0x%08x (%s): %d sites"%(t,name,len(v)))
    if v: print("   first 12:",[hex(x) for x in v[:12]])
# reverse: who calls them, grouped by enclosing ctor entry
tbln=(0x815da4-0x812000)//4
E=list(struct.unpack_from('<%dI'%tbln,data,r2o(0x812000)))
import bisect
ENT=E[1:]
def owner(a):
    i=bisect.bisect_right(ENT,a)-1
    return i+1 if i>=0 else None
for t in (0x4cad50,0x4cade0,0x7c5f00):
    v=sites.get(t,[])
    own=defaultdict(int)
    for a in v:
        o=owner(a)
        if o: own[o]+=1
    print(" 0x%08x: %d sites inside ctor range, distinct ctor entries=%d"%(t,len(v),len(own)))
