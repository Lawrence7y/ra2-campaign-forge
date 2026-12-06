#!/usr/bin/env python3
# R284 m12 FINAL: Init Commands 0x532150 registers 89 command objects in 2 waves (42 inline vtable / 47 ctor).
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
        if sva<=rva<sva+max(vsz,rsz): return roff+(rva-sva)
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=96):
    o=va2off(va)
    if o is None: return None
    try: return d[o:o+n].split(b'\0')[0].decode('ascii')
    except: return None
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
chk("P0 Init Commands body 2208 insns",len(ins)==2208,str(len(ins)))
def imm_of(x):
    if x.operands and x.operands[0].type==X86_OP_IMM: return x.operands[0].imm
    return None
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and imm_of(x)==0x7c8e17:
        size=None
        for j in range(max(0,i-4),i):
            v=imm_of(ins[j])
            if ins[j].mnemonic=='push' and v is not None: size=v
        alloc.append([x.address,size,i])
chk("P1 alloc sites == 89",len(alloc)==89,str(len(alloc)))
chk("P2 only sizes 4/8",set(a[1] for a in alloc)=={4,8},str(sorted(set(a[1] for a in alloc))))
rows=[]
for n,a in enumerate(alloc):
    a_va,sz,i=a
    end=alloc[n+1][2] if n+1<len(alloc) else len(ins)
    blk=ins[i:end]
    vt=None; idv=None; ctor=None; shape=None; store=None
    for k,x in enumerate(blk):
        if x.mnemonic=='mov' and len(x.operands)==2 and x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base:
            base=x.reg_name(x.operands[0].mem.base); disp=x.operands[0].mem.disp
            val=imm_of(x) if x.operands[1].type==X86_OP_IMM else None
            if base=='eax' and disp==0 and val is not None and sec(val)=='.rdata': vt=val
            if base=='eax' and disp==4 and val is not None: idv=val
        if x.mnemonic=='push':
            v=imm_of(x)
            if v is not None and v<0x100 and k>0: idv=v if idv is None else idv
        if x.mnemonic=='call':
            v=imm_of(x)
            if v is not None and sec(v)=='.text' and v!=0x7c8e17:
                ctor=v
    if vt is not None: shape='inline'
    elif ctor is not None: shape='ctor'
    # store path
    for k,x in enumerate(blk):
        if x.mnemonic=='mov' and x.operands[0].type==X86_OP_MEM and x.operands[0].mem.base:
            if disp==0: pass
    path=None
    for k,x in enumerate(blk):
        if x.mnemonic=='call' and imm_of(x)==0x538780: path='member'; break
    if path is None:
        for k,x in enumerate(blk):
            if x.mnemonic=='mov' and x.operands[0].type==X86_OP_MEM:
                m=x.operands[0].mem
                if x.reg_name(m.base)=='ecx' and m.index!=0 and x.reg_name(m.index)=='eax':
                    # need base loaded from 0x87f65c earlier
                    for j in range(max(0,k-4),k):
                        if blk[j].mnemonic=='mov' and blk[j].operands[0].type==X86_OP_REG and blk[j].reg_name(blk[j].operands[0].reg)=='ecx' and blk[j].operands[1].type==X86_OP_MEM and blk[j].operands[1].mem.disp==0x87f65c:
                            path='manual'; break
                if path: break
    cls=None; cv=None
    if shape=='inline': cls=rtti(vt)
    elif ctor:
        o=va2off(ctor); body=list(md.disasm(d[o:o+0x30],ctor))
        for x in body:
            if x.mnemonic=='mov' and len(x.operands)==2 and x.operands[0].type==X86_OP_MEM and x.operands[1].type==X86_OP_IMM:
                m=x.operands[0].mem
                if x.reg_name(m.base)=='eax' and m.disp==0 and sec(x.operands[1].imm)=='.rdata':
                    cv=x.operands[1].imm; break
            if x.mnemonic.startswith('ret'): break
        cls=rtti(cv) if cv else None
    rows.append(dict(n=n+1,alloc=a_va,size=sz,shape=shape,vt=vt,cv=cv,id=idv,ctor=ctor,cls=cls,path=path))
from collections import Counter
print("shape:",dict(Counter(r['shape'] for r in rows)))
print("path:",dict(Counter(r['path'] for r in rows)))
chk("P3 every block has shape+path",all(r['shape'] and r['path'] for r in rows),str([(r['n'],r['shape'],r['path']) for r in rows if not(r['shape'] and r['path'])]))
chk("P4 every block resolves RTTI class",all(r['cls'] for r in rows),str([r['n'] for r in rows if not r['cls']]))
chk("P5 42 inline / 47 ctor",Counter(r['shape'] for r in rows)==Counter({'inline':42,'ctor':47}),str(dict(Counter(r['shape'] for r in rows))))
chk("P6 42 manual / 47 member insert",Counter(r['path'] for r in rows)==Counter({'manual':42,'member':47}),str(dict(Counter(r['path'] for r in rows))))
chk("P7 41 blocks size 4 + 48 size 8",Counter(r['size'] for r in rows)==Counter({4:41,8:48}),str(dict(Counter(r['size'] for r in rows))))
print("=== 89 registrations ===")
for r in rows:
    print(" %2d %08x sz%d %-6s vt/ctor %-8s id %-3s %-40s %s"%(r['n'],r['alloc'],r['size'],r['shape'],
        ("%08x"%(r['vt'] or r['cv'])), ("%d"%r['id']) if r['id'] is not None else '-', r['cls'], r['path']))
per={}
for r in rows: per.setdefault(r['cls'],[]).append(r['id'])
print("distinct classes:",len(per))
for k in sorted(per): print("  %-42s n=%2d ids=%s"%(k,len(per[k]),per[k]))
ids=[r['id'] for r in rows if r['id'] is not None]
chk("P8 every registration has an id",len(ids)==89,"%d/89"%len(ids))
# per-class id uniqueness
dupcls=[]
for k,v in per.items():
    vv=[x for x in v if x is not None]
    if len(vv)!=len(set(vv)): dupcls.append((k,vv))
chk("P9 ids unique within each class",not dupcls,str(dupcls))
chk("P10 total ids 1..10 ordinal per class",set(ids)==set(range(1,11)),str(sorted(set(ids))))
print("=== ctor census (outside-body xref included) ===")
for c in sorted(set(r['ctor'] for r in rows if r['ctor'])):
    ids_c=[r['id'] for r in rows if r['ctor']==c]
    cv=[r['cv'] for r in rows if r['ctor']==c][0]
    print("  ctor %08x vt %08x %-42s n=%2d ids=%s"%(c,cv,rtti(cv),len(ids_c),ids_c))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
