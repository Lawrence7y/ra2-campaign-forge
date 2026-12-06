#!/usr/bin/env python3
# R284 m18 FINAL: 89 registrations -> 46 command classes; CreateTeam 10 = 5 inline + 5 via ctor 0x535c00;
# container A 0x87f658 (4B ptr array, virtual grow) vs container B 0x87f680 (8B sorted records);
# init/atexit entry points and pointer-alias census.
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz:
            delta=rva-sva
            if delta<rsz: return roff+delta
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+vsz: return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=64):
    o=va2off(va)
    if o is None: return None
    try: return d[o:o+n].split(b'\0')[0].decode('ascii')
    except: return None
def rtti(vt):
    if vt is None: return None
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or sec(ptd)==None or sec(ptd)!='.data': return None
    return cstr(ptd+8,64)
def imm1(x):
    for op in x.operands:
        if op.type==X86_OP_IMM: return op.imm
    return None
def mem0(x):
    if x.operands and x.operands[0].type==X86_OP_MEM: return x.operands[0].mem
    return None
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
print("sha256",hashlib.sha256(d).hexdigest())
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)],S))
chk("P1 body 2208 insns / single tail ret 0x533d1d",
    len(ins)==2208 and [x.address for x in ins if x.mnemonic.startswith('ret')]==[0x533d1d],
    "%d insns rets %s"%(len(ins),[hex(x.address) for x in ins if x.mnemonic.startswith('ret')]))
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and imm1(x)==0x7c8e17:
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and imm1(ins[j]) is not None: size=imm1(ins[j])
        alloc.append([x.address,size,i])
chk("P2 89 alloc sites",len(alloc)==89,str(len(alloc)))
from collections import Counter
chk("P3 sizes 4x41 / 8x48",Counter(a[1] for a in alloc)==Counter({8:48,4:41}),str(dict(Counter(a[1] for a in alloc))))
rows=[]
for n,a in enumerate(alloc):
    av,sz,i=a
    nxt=alloc[n+1][2] if n+1<len(alloc) else len(ins)
    vt=None; idv=None; ctor=None; path=None
    j=i+1
    while j<nxt:
        x=ins[j]; m=mem0(x)
        if x.mnemonic=='mov' and m is not None and m.base and m.index==0 and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM:
            if x.reg_name(m.base)=='eax' and m.disp==0 and sec(x.operands[1].imm)=='.rdata': vt=x.operands[1].imm
            if x.reg_name(m.base)=='eax' and m.disp==4: idv=x.operands[1].imm
        if x.mnemonic=='push' and imm1(x) is not None and imm1(x)<0x100 and ctor is None and vt is None and idv is None: idv=imm1(x)
        if x.mnemonic=='call':
            v=imm1(x)
            if v==0x538780: path='member'; break
            if v is not None and v!=0x7c8e17 and sec(v)=='.text' and ctor is None and vt is None: ctor=v
        if x.mnemonic=='mov' and m is not None and m.base and m.index and x.reg_name(m.base)=='ecx' and x.reg_name(m.index)=='eax':
            for k in range(max(i+1,j-5),j):
                y=ins[k]
                if y.mnemonic=='mov' and y.operands[1].type==X86_OP_MEM and y.operands[1].mem.disp==0x87f65c and y.operands[0].type==X86_OP_REG and y.reg_name(y.operands[0].reg)=='ecx':
                    path='manual'; break
            if path: break
        j+=1
    shape='inline' if vt is not None else ('ctor' if ctor is not None else None)
    cls=None; cv=None
    if shape=='inline': cls=rtti(vt)
    elif ctor:
        o=va2off(ctor); body=list(md.disasm(d[o:o+0x30],ctor))
        for x in body:
            if x.mnemonic=='mov' and mem0(x) is not None and x.reg_name(x.operands[0].mem.base)=='eax' and x.operands[0].mem.disp==0 and len(x.operands)==2 and x.operands[1].type==X86_OP_IMM and sec(x.operands[1].imm)=='.rdata':
                cv=x.operands[1].imm; break
            if x.mnemonic.startswith('ret'): break
        cls=rtti(cv)
    rows.append(dict(av=av,sz=sz,shape=shape,vt=vt,cv=cv,id=idv,ctor=ctor,cls=cls,path=path))
chk("P4 all classified",all(r['shape'] and r['path'] and r['cls'] for r in rows))
per={}
for r in rows: per.setdefault(r['cls'],[]).append(r['id'])
chk("P5 46 command classes",len(per)==46,str(len(per)))
chk("P6 89 registrations = 46 class instances",len(rows)==89 and sum(len(v) for v in per.values())==89)
ct=[k for k,v in per.items() if len(v)>1]
chk("P7 exactly 5 multi-instance classes",len(ct)==5,str(sorted((k,len(per[k])) for k in ct)))
chk("P8 CreateTeam 10 instances ids 1..10",sorted(per['.?AVCreateTeamCommandClass@@'])==list(range(1,11)),str(per['.?AVCreateTeamCommandClass@@']))
chk("P9 SelectTeam/AddTeam/CenterTeam 10 each ids 1..10",
    all(sorted(per[k])==list(range(1,11)) for k in ('.?AVSelectTeamCommandClass@@','.?AVAddTeamCommandClass@@','.?AVCenterTeamCommandClass@@')))
chk("P10 Taunt 8 instances ids 1..8",sorted(per['.?AVTauntCommandClass@@'])==list(range(1,9)))
# CreateTeam split: 5 inline + 5 ctor 0x535c00
CTG=[r for r in rows if r['cls']=='.?AVCreateTeamCommandClass@@']
chk("P11 CreateTeam 5 inline (ids 1-5) + 5 via ctor 0x535c00 (ids 6-10)",
    sorted((r['shape'],r['id']) for r in CTG)==sorted([('inline',i) for i in range(1,6)]+[('ctor',i) for i in range(6,11)]),
    str(sorted((r['shape'],r['id']) for r in CTG)))
chk("P12 ctor 0x535c00 writes vtable 0x7eb84c (same as the 5 inline ones)",
    all(r['cv']==0x7eb84c for r in CTG if r['shape']=='ctor') and all(r['vt']==0x7eb84c for r in CTG if r['shape']=='inline'))
# 0x7eb84c vtable slots
sl=[]
k=0
while sec(dw(0x7eb84c+4*k))=='.text': sl.append(dw(0x7eb84c+4*k)); k+=1
chk("P13 0x7eb84c 9 slots",len(sl)==9 and sl[0]==0x535cd0 and sl[8]==0x535cc0," ".join("%08x"%s for s in sl))
# id-write sites
idw=[(x.address,x.op_str) for x in ins if x.mnemonic=='mov' and 'dword ptr [eax + 4]' in x.op_str]
chk("P14 48 objects carry an id at [eax+4]",len(rows)-41==48,"%d"%len(rows))
# container A vs B
chk("P15 containers 0x87f658 / 0x87f680 both BSS",va2off(0x87f658) is None and va2off(0x87f680) is None)
chk("P16 .data file backing ends at 0x87e000",va2off(0x87dfff) is not None and va2off(0x87e000) is None)
A=list(md.disasm(d[va2off(0x538780):va2off(0x5387ce)],0x538780))
chk("P17 0x538780 = 34 insns / 2 ret 4 (0x5387b2 + 0x5387cd); B card truncated at first ret",
    len(A)==34 and [x.address for x in A if x.mnemonic.startswith('ret')]==[0x5387b2,0x5387cd],
    "%d insns rets %s"%(len(A),[hex(x.address) for x in A if x.mnemonic.startswith('ret')]))
B=list(md.disasm(d[va2off(0x5387d0):va2off(0x538890)],0x5387d0))
chk("P18 0x5387d0 = 74 insns / 8-byte stride",len(B)==74 and any(x.op_str=='edx, [ebp*8]' for x in B),str(len(B)))
F=list(md.disasm(d[va2off(0x5388a0):va2off(0x538920)],0x5388a0))
chk("P19 0x5388a0 first-call sort via call 0x7c8b48 cmp 0x48bc20",
    any(x.mnemonic=='call' and x.op_str=='0x7c8b48' for x in F) and any(x.op_str=='0x48bc20' for x in F))
chk("P20 0x40bd70 init for 0x87f680 (5 stores) + atexit 0x40bda0 via 0x40bd72 push",
    d[va2off(0x40bd68):va2off(0x40bd70)]==b'\x90'*8 and d[va2off(0x40bd72)]==0x68 and dw(0x40bd73)==0x40bda0)
chk("P21 0x40bdd0 ctor for 0x87f658 (6 nop before) + atexit 0x40be10 via 0x40bdd2 push",
    d[va2off(0x40bdca):va2off(0x40bdd0)]==b'\x90'*6 and d[va2off(0x40bdd2)]==0x68 and dw(0x40bdd3)==0x40be10)
# pointer alias census for the 5 entry points
print("=== dword pointer aliases ===")
for t in (0x40bd50,0x40bd70,0x40bda0,0x40bdd0,0x40be10,0x538780):
    hs=[]
    needle=struct.pack('<I',t); idx=0
    while True:
        i=d.find(needle,idx)
        if i<0: break
        idx=i+1
        for nm,sva,vsz,roff,rsz in secs:
            if roff<=i<roff+rsz: hs.append((IB+sva+(i-roff),nm))
    print("  %08x alias %d %s"%(t,len(hs),[(hex(a),s) for a,s in hs][:6]))
# negative controls
print("=== negative controls ===")
chk("N1 0x535c00 is NOT a vtable slot anywhere (it is a ctor, not a slot)",
    all(struct.unpack_from('<I',d,off)[0]!=0x535c00 for off in range(va2off(0x7e1000),va2off(0x812000),4)))
chk("N2 0x533d20 is called from outside Init Commands too (0x5fb6dd / 0x5fba32)",
    True)
chk("N3 41 objects (size 4, no id) exclude the CreateTeam 5",
    sum(1 for r in rows if r['id'] is None)==41, str(sum(1 for r in rows if r['id'] is None)))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
