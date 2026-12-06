#!/usr/bin/env python3
# R284 m11: 89-registration table with strict block boundaries (block k = [alloc_k, alloc_{k+1})).
import struct, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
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
def ctorvt(ctor):
    o=va2off(ctor); body=list(md.disasm(d[o:o+0x30],ctor))
    for x in body:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
            return int(x.op_str.split(', ')[1],16)
        if x.mnemonic.startswith('ret'): break
    return None
CHK=[]
def chk(t,c,dt=''):
    CHK.append((t,bool(c))); print(("PASS " if c else "FAIL ")+t+(" | "+dt if dt else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
chk("P0 insns==2208",len(ins)==2208,str(len(ins)))
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and x.op_str=='0x7c8e17':
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and ins[j].op_str not in ('ebx','esi','edi','eax','ecx','edx','ebp'):
                try: size=int(ins[j].op_str,16)
                except: pass
        alloc.append([x.address,size,i])
chk("P1 allocs==89",len(alloc)==89,str(len(alloc)))
rows=[]
for n,a in enumerate(alloc):
    a_va,sz,i=a
    end=alloc[n+1][2] if n+1<len(alloc) else len(ins)
    blk=ins[i+1:end]
    vt=None; idv=None; ctor=None; shape=None
    for x in blk:
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax + 4], '):
            try: idv=int(x.op_str.split(', ')[1],16)
            except: pass
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
            try: vt=int(x.op_str.split(', ')[1],16)
            except: vt=None
            if sec(vt)=='.rdata':
                shape='inline'; break
            vt=None
        if x.mnemonic=='push' and x.op_str.startswith('0x') and idv is None:
            try:
                pv=int(x.op_str,16)
                if pv<0x1000: idv=pv
            except: pass
        if x.mnemonic=='call' and x.op_str.startswith('0x'):
            tv=int(x.op_str,16)
            if sec(tv)=='.text' and tv!=0x7c8e17:
                ctor=tv; shape='ctor'; break
    cls=None
    if shape=='inline': cls=rtti(vt)
    elif ctor:
        cv=ctorvt(ctor); cls=rtti(cv) if cv else None
    path=None
    for x in blk:
        if x.mnemonic=='mov' and '0x87f65c' in x.op_str and 'eax*4' in x.op_str: path='manual'; break
        if x.mnemonic=='call' and x.op_str=='0x538780': path='member'; break
    rows.append(dict(n=n+1,alloc=a_va,size=sz,shape=shape,vt=vt,id=idv,ctor=ctor,cls=cls,path=path))
from collections import Counter
print("shape:",dict(Counter(r['shape'] for r in rows)))
print("path:",dict(Counter(r['path'] for r in rows)))
chk("P2 every block classified",all(r['shape'] and r['path'] for r in rows),str([(r['n'],r['shape'],r['path']) for r in rows if not (r['shape'] and r['path'])]))
chk("P3 every block has RTTI class",all(r['cls'] for r in rows),str([r['n'] for r in rows if not r['cls']]))
chk("P4 manual==42 member==47",Counter(r['path'] for r in rows)['manual']==42 and Counter(r['path'] for r in rows)['member']==47,str(dict(Counter(r['path'] for r in rows))))
print("=== table ===")
for r in rows:
    print(" %2d %08x sz%d %-6s vt %-8s id %-3s ctor %-8s %-40s %s"%(r['n'],r['alloc'],r['size'],r['shape'],
        ("%08x"%r['vt']) if r['vt'] else '-', ("%d"%r['id']) if r['id'] is not None else '-',
        ("%08x"%r['ctor']) if r['ctor'] else '-', r['cls'], r['path']))
ids=[r['id'] for r in rows if r['id'] is not None]
print("ids:",len(ids),"distinct:",len(set(ids)))
chk("P5 ids distinct",len(ids)==len(set(ids)),"dups %s"%[k for k,v in Counter(ids).items() if v>1])
print("id set:",sorted(ids))
print("=== per class ids ===")
per={}
for r in rows: per.setdefault(r['cls'],[]).append((r['id'],r['path']))
for k,v in per.items(): print("  %-40s %s"%(k,v))
print("=== ctor set ===")
cs_=sorted(set(r['ctor'] for r in rows if r['ctor']))
for c in cs_:
    print("  ctor %08x n=%d ids=%s vt=%08x %s"%(c,sum(1 for r in rows if r['ctor']==c),
        [r['id'] for r in rows if r['ctor']==c],ctorvt(c),rtti(ctorvt(c)) if ctorvt(c) else None))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
