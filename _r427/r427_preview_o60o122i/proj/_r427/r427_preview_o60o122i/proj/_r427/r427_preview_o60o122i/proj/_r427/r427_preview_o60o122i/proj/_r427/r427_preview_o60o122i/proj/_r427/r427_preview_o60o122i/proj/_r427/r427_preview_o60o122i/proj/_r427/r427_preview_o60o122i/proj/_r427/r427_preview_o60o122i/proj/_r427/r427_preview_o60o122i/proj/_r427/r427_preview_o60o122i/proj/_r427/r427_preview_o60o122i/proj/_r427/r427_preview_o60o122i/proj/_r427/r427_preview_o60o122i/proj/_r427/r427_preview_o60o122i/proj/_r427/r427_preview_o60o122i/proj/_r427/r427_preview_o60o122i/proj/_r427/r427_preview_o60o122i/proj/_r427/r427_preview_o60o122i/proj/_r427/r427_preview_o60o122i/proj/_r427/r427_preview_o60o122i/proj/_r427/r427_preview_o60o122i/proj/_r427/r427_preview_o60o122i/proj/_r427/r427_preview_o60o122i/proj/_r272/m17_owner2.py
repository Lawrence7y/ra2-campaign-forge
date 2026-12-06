#!/usr/bin/env python3
# R272 m17: function ownership of the 2201 outside-body slot-read sites (m15 numbers),
# with reachability validation. Reports the per-function distinct-unit histogram, so the
# R271 statement "only 1 function reads >=3 units (0x42c290)" can be judged.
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
mdd=Cs(CS_ARCH_X86,CS_MODE_32)
entries=set(struct.unpack('<3944I', rd(0x812004,3944*4)))
# ctor bodies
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
READS=[]
pos=TVA; n=0
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA:TRAW+pos-TVA+0x10000]
    got,last=False,None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1
        for idx,op in enumerate(ins.operands):
            if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
            a=op.mem.disp&0xffffffff
            if a not in SLOT: continue
            ac=op.access or 0
            if ac&1: READS.append((ins.address,a))
    if not got: pos+=1
    else: pos=last
out=[r for r in READS if not in_body(r[0])]
print('# read operands=%d outside=%d slots=%d units=%d'%(len(READS),len(out),
      len({a for _,a in out}), len({SLOT[a][0] for _,a in out})))
# starts
starts=set(entries)
pos=TVA
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA:TRAW+pos-TVA+0x10000]
    got,last=False,None
    for addr,size,mn,ops in mdd.disasm_lite(blob,pos):
        got=True; last=addr+size
        if mn in ('call','jmp') and ops.startswith('0x'):
            try: starts.add(int(ops.split(',')[0],16))
            except Exception: pass
    if not got: pos+=1
    else: pos=last
raw=D[TRAW:TRAW+TRS]; i=0
while i<len(raw)-3:
    if raw[i]==0xcc and raw[i+1]==0xcc:
        j=i
        while j<len(raw) and raw[j]==0xcc: j+=1
        starts.add(TVA+j); i=j
    else: i+=1
sl=sorted(s for s in starts if TVA<=s<TVA+TRS)
print('# start candidates=%d'%len(sl))
def owner(site):
    k=bisect.bisect_right(sl,site)-1
    for t in range(k,max(-1,k-6),-1):
        st=sl[t]
        if site-st>0x4000: break
        for ins in md.disasm(rd(st, site-st+16), st):
            if ins.address==site: return st
            if ins.address>site: break
    return None
per=collections.defaultdict(set); cnt=collections.Counter()
unowned=0
for site,a in out:
    o=owner(site)
    if o is None: unowned+=1; continue
    per[o].add(SLOT[a][0]); cnt[o]+=1
print('# unowned sites=%d ; functions=%d'%(unowned,len(per)))
hist=collections.Counter(len(v) for v in per.values())
print('# histogram distinct-units-per-function: %s'%dict(sorted(hist.items())))
print('# MAX distinct units in one function = %d'%max(len(v) for v in per.values()))
top=sorted(per.items(), key=lambda kv:(-len(kv[1]),kv[0]))[:8]
for st,us in top:
    print('   fn %08x units=%d sites=%d units_list=%s'%(st,len(us),cnt[st],sorted(us)[:10]))
print('# functions reading >=3 distinct units: %s'%[hex(s) for s,u in per.items() if len(u)>=3])
print('# is 0x42c290 among owners? %s'%(0x42c290 in per))
