#!/usr/bin/env python3
# R284 m10: full 89-registration table of Init Commands 0x532150 + class/id census + insert-path split.
import struct, hashlib, sys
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
    b=d[o:o+n].split(b'\0')[0]
    try: return b.decode('ascii')
    except: return None
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
CHK=[]
def chk(tag,cond,dt=''):
    CHK.append((tag,bool(cond))); print(("PASS " if cond else "FAIL ")+tag+(" | "+dt if dt else ""))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
S,E=0x532150,0x533d1e
ins=list(md.disasm(d[va2off(S):va2off(E)], S))
chk("P0 insns==2208", len(ins)==2208, str(len(ins)))
alloc=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and x.op_str=='0x7c8e17':
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and ins[j].op_str not in ('ebx','esi','edi','eax','ecx','edx','ebp'):
                try: size=int(ins[j].op_str,16)
                except: pass
        alloc.append((x.address,size,i))
chk("P1 allocs==89", len(alloc)==89, str(len(alloc)))
rows=[]
for n,(a_va,sz,i) in enumerate(alloc):
    vt=None; idv=None; ctor=None; shape=None
    win=ins[i+1:i+12]
    for k,x in enumerate(win):
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax + '):
            try: idv=int(x.op_str.split(', ')[1],16)
            except: pass
        if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
            try: vt=int(x.op_str.split(', ')[1],16)
            except: vt=None
            shape='inline'; break
        if x.mnemonic=='push' and x.op_str.startswith('0x'):
            try: idv=int(x.op_str,16)
            except: pass
        if x.mnemonic=='call' and x.op_str.startswith('0x'):
            ctor=int(x.op_str,16); shape='ctor'; break
    # class = vtable of the produced object: inline vtable, or ctor's written vtable
    cls=None
    if shape=='inline': cls=rtti(vt)
    elif ctor:
        o=va2off(ctor); body=list(md.disasm(d[o:o+0x40],ctor))
        for x in body:
            if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
                cls=rtti(int(x.op_str.split(', ')[1],16)); break
            if x.mnemonic=="mov dword ptr [esi],".replace('"',"'") :
                pass
        if cls is None:
            # ctor writes through esi or others: look for any .rdata imm in body
            for x in body:
                for tok in x.op_str.replace('[',' ').replace(']',' ').replace(',',' ').split():
                    if tok.startswith('0x') and len(tok)>6:
                        v=int(tok,16)
                        if sec(v)=='.rdata' and rtti(v): cls=rtti(v); break
                if cls: break
    # insert path: manual inline store to [0x87f65c+idx*4] OR call 0x538780 within next 20 insns
    path=None
    tail=ins[i+1:i+26]
    for x in tail:
        if '0x87f65c' in x.op_str and x.mnemonic=='mov' and x.op_str.startswith('dword ptr [ecx + eax*4]'):
            path='manual'; break
        if x.mnemonic=='call' and x.op_str=='0x538780':
            path='member'; break
    rows.append(dict(n=n+1,alloc=a_va,size=sz,shape=shape,vt=vt,id=idv,ctor=ctor,cls=cls,path=path))
from collections import Counter
print("shape:",Counter(r['shape'] for r in rows))
print("path:",Counter(r['path'] for r in rows))
print("classes distinct:",len(set(r['cls'] for r in rows)))
chk("P2 all rows have class", all(r['cls'] for r in rows), str([r['n'] for r in rows if not r['cls']]))
chk("P3 all rows have path", all(r['path'] for r in rows), str([r['n'] for r in rows if not r['path']]))
chk("P4 inline+ctor paths split", Counter(r['path'] for r in rows)['manual']==42, str(Counter(r['path'] for r in rows)))
print("=== registration table ===")
for r in rows:
    print(" %2d alloc %08x sz %d %-6s vt %-8s id %-4s ctor %-8s %-38s %s"%(
        r['n'],r['alloc'],r['size'],r['shape'],
        ("%08x"%r['vt']) if r['vt'] else '-',
        ("%d"%r['id']) if r['id'] is not None else '-',
        ("%08x"%r['ctor']) if r['ctor'] else '-',
        r['cls'] or '?', r['path']))
ids=[r['id'] for r in rows if r['id'] is not None]
print("ids present:",len(ids)," distinct:",len(set(ids)))
dupid=[k for k,v in Counter(ids).items() if v>1]
print("duplicate ids:",dupid)
chk("P5 no duplicate command ids", not dupid, str(dupid))
print("id set:",sorted(ids))
# per-class id list
print("=== per class ids ===")
per={}
for r in rows: per.setdefault(r['cls'],[]).append(r['id'])
for k,v in per.items(): print("  %-40s %s"%(k,v))
print("SUMMARY %d PASS / %d FAIL"%(sum(1 for _,c in CHK if c),sum(1 for _,c in CHK if not c)))
