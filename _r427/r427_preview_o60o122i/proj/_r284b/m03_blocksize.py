#!/usr/bin/env python3
# R284 m03: per-registration-block allocation sizes + tag/command object field writes.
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
    return d[o:o+n].split(b'\0')[0].decode('latin1')
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    return cstr(ptd+8,64) if ptd and sec(ptd+8) else None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
START=0x532150; END=0x533d1e
ins=list(md.disasm(d[va2off(START):va2off(END)], START))
# alloc sites: call 0x7c8e17 preceded by push imm
allocs=[]
for i,x in enumerate(ins):
    if x.mnemonic=='call' and x.op_str=='0x7c8e17':
        size=None
        for j in range(max(0,i-4),i):
            if ins[j].mnemonic=='push' and ins[j].op_str not in ('ebx','esi','edi','eax','ecx','edx','ebp'):
                try: size=int(ins[j].op_str,16)
                except: pass
        allocs.append((x.address,size))
print("alloc sites (call 0x7c8e17): %d"%len(allocs))
from collections import Counter
print("size histogram:", Counter(s for _,s in allocs))
# command-object sites: 'mov dword ptr [eax], <rdata>' after alloc
cmdsites=[]
for i,x in enumerate(ins):
    if x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax], '):
        try: imm=int(x.op_str.split(', ')[1],16)
        except: continue
        if sec(imm)=='.rdata':
            cmdsites.append((x.address,imm))
print("command-object vtable writes: %d"%len(cmdsites))
# for each cmd site, size of the alloc immediately preceding it
print("=== block table: idx, alloc_va,size, vt_va, rtti_name, field writes after vt write until next alloc ===")
rows=[]
for k,(site,vt) in enumerate(cmdsites):
    # nearest preceding alloc
    prev=[a for a in allocs if a[0]<site]
    alloc_va,sz=(prev[-1] if prev else (None,None))
    nxt=[a[0] for a in allocs if a[0]>site]
    nxt=nxt[0] if nxt else END
    # collect field writes on eax between alloc and next alloc
    fw=[]
    for x in ins:
        if alloc_va<x.address<nxt and x.mnemonic=='mov' and x.op_str.startswith('dword ptr [eax + '):
            fw.append((x.address,x.op_str))
        if alloc_va<x.address<nxt and x.mnemonic=='mov' and x.op_str.startswith('byte ptr [eax + '):
            fw.append((x.address,x.op_str))
    rows.append((k+1,alloc_va,sz,vt,rtti(vt),site,fw))
for r in rows:
    print(" %2d alloc %08x size %-6s vt %08x %-34s vtwrite %08x writes %s"%(r[0],r[1],r[2],r[3],r[4],r[5],";".join("%s@%08x"%(o,a) for a,o in r[6])))
print("=== tag-object writes (mov dword ptr [eax], <rdata> immediately after alloc of size 4) ===")
