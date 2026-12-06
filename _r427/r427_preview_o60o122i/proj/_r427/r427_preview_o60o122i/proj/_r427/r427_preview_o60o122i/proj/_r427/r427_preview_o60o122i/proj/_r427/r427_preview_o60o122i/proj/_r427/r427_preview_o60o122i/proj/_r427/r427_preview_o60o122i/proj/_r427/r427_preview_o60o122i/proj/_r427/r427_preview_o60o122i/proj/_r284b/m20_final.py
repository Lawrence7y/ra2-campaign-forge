#!/usr/bin/env python3
# R284 m20 FINAL: consolidated, self-checking measurement of every number claimed this round.
# NOTE: RTTI chain layout is COL[-4] -> .rdata COL {sig,offset,cd,pTypeDescriptor,pClassHierarchy}
#       with TypeDescriptor living in .data here (0x826d90 family), NOT .rdata. Earlier m08..m14
#       missed classes because they required .rdata.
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
    if not ptd or sec(ptd)!='.data': return None
    name=cstr(ptd+8,64)
    return name if name and name.startswith('.?A') else None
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
print("size",len(d),"ImageBase 0x400000")
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)],S))
rets=[x.address for x in ins if x.mnemonic.startswith('ret')]
chk("P1 0x532150 body = 2208 insns, single trailing ret 0x533d1d",len(ins)==2208 and rets==[0x533d1d],"%d insns rets %s"%(len(ins),[hex(a) for a in rets]))
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and imm1(x)==0x7c8e17:
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and imm1(ins[j]) is not None: size=imm1(ins[j])
        alloc.append([x.address,size,i])
from collections import Counter
chk("P2 89 alloc sites",len(alloc)==89,str(len(alloc)))
chk("P3 alloc sizes 4x41 + 8x48",Counter(a[1] for a in alloc)==Counter({8:48,4:41}),str(dict(Counter(a[1] for a in alloc))))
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
chk("P4 89/89 rows fully classified",all(r['shape'] and r['path'] and r['cls'] for r in rows),str([(r['av'],r['shape'],r['path'],r['cls']) for r in rows if not(r['shape'] and r['path'] and r['cls'])]))
chk("P5 42 inline-vtable + 47 ctor",Counter(r['shape'] for r in rows)==Counter({'ctor':47,'inline':42}))
chk("P6 42 manual insert + 47 member-insert",Counter(r['path'] for r in rows)==Counter({'manual':42,'member':47}))
per={}
for r in rows: per.setdefault(r['cls'],[]).append(r)
chk("P7 46 command classes over 89 registrations",len(per)==46 and len(rows)==89,str(len(per)))
multi={k:v for k,v in per.items() if len(v)>1}
chk("P8 exactly 5 multi-instance classes",sorted((k.split('AV')[1][:-2],len(v)) for k,v in multi.items())==[('AddTeamCommandClass',10),('CenterTeamCommandClass',10),('CreateTeamCommandClass',10),('SelectTeamCommandClass',10),('TauntCommandClass',8)],
    str(sorted((k,len(v)) for k,v in multi.items())))
chk("P9 CreateTeam 10 = 5 inline ids 1..5 + 5 ctor0x535c00 ids 6..10",
    sorted((r['shape'],r['id']) for r in per['.?AVCreateTeamCommandClass@@'])==sorted([('inline',i) for i in range(1,6)]+[('ctor',i) for i in range(6,11)]),
    str(sorted((r['shape'],r['id']) for r in per['.?AVCreateTeamCommandClass@@'])))
chk("P10 ctor 0x535c00 vt == 0x7eb84c (identical to inline CreateTeam)",all(r['cv']==0x7eb84c for r in per['.?AVCreateTeamCommandClass@@'] if r['shape']=='ctor'))
sl=[]; k=0
while sec(dw(0x7eb84c+4*k))=='.text': sl.append(dw(0x7eb84c+4*k)); k+=1
chk("P11 0x7eb84c = 9 slots",sl==[0x535cd0,0x535c20,0x535c40,0x535c70,0x535c90,0x535bd0,0x535be0,0x535bf0,0x535cc0]," ".join("%08x"%s for s in sl))
idw=[(x.address,imm1(x)) for x in ins if x.mnemonic=='mov' and mem0(x) is not None and mem0(x).disp==4 and x.operands[1].type==X86_OP_IMM]
chk("P12 exactly 5 inline id writes at [eax+4], all CreateTeam",len(idw)==5,str(len(idw)))
chk("P13 those 5 sites are 0x533140/1b4/228/29c/310 with ids 1..5",
    [(a,i) for a,i in idw]==[(0x533140,1),(0x5331b4,2),(0x533228,3),(0x53329c,4),(0x533310,5)],str([(hex(a),i) for a,i in idw]))
_ctor_rows=[r for r in rows if r['shape']=='ctor']
chk("P12b remaining 43 ctor-form registrations carry their id as push imm",sum(1 for r in _ctor_rows if r['id'] is not None)==43,str(sum(1 for r in _ctor_rows if r['id'] is not None)))
ctorid={}
for r in rows:
    if r['shape']=='ctor': ctorid.setdefault(r['ctor'],[]).append(r['id'])
chk("P14 9 ctors with id groups",len(ctorid)==9,str({hex(k):v for k,v in sorted(ctorid.items())}))
chk("P15 ctor id groups match 5-wave structure",
    ctorid.get(0x535c00)==[6,7,8,9,10] and ctorid.get(0x535fc0)==list(range(1,11)) and ctorid.get(0x5360b0)==list(range(1,11))
    and ctorid.get(0x5361a0)==list(range(1,11)) and ctorid.get(0x536290)==list(range(1,9))
    and all(ctorid.get(c)==[None] for c in (0x537b40,0x537dd0,0x537e70,0x537f10)))
chk("P16 46 classes = 41 single + 4x10 + 1x8 instance classes",
    sum(1 for k,v in per.items() if len(v)==1)==41 and sum(1 for k,v in per.items() if len(v)==10)==4 and sum(1 for k,v in per.items() if len(v)==8)==1)
print("=== 89 registrations (alloc / size / shape / vtable / id / class / insert) ===")
for r in rows:
    print(" %08x sz%d %-6s vt %-8s id %-3s %-42s %s"%(r['av'],r['sz'],r['shape'],"%08x"%(r['vt'] or r['cv']),("%d"%r['id']) if r['id'] is not None else '-',r['cls'],r['path']))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
