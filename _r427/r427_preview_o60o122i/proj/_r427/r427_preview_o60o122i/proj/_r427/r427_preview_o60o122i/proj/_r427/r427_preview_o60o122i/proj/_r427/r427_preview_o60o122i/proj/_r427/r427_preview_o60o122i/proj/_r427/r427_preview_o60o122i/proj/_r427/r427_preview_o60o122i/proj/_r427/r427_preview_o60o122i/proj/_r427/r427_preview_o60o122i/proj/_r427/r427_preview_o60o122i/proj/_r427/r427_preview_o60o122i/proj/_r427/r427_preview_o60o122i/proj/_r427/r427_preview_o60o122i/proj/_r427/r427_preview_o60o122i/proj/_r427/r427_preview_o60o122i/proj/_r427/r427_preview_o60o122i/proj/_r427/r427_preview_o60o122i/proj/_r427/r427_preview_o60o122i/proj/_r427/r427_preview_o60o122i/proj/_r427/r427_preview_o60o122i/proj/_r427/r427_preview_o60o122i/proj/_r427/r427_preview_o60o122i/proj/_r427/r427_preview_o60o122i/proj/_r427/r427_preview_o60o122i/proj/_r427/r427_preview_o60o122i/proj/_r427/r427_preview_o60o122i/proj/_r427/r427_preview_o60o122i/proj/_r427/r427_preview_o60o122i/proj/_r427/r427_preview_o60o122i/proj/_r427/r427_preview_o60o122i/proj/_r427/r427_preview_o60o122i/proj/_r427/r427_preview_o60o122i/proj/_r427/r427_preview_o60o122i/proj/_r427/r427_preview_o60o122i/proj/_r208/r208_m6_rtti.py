# -*- coding: utf-8 -*-
"""R208 m6：4 张 vftable 的 MSVC RTTI 链（COL -> TypeDescriptor -> name）+ 0x6f1357/0x6f1595/0x410800 体 + 双字节键拼装"""
import sys, struct
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=160):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n); return DATA[o:e] if e>o else DATA[o:o+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
del code
ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)
def one(a):
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a)); return (a,sz,g[0].mnemonic,g[0].op_str)
def body(fa,maxt=900):
    k=IDX.get(fa)
    if k is None: return None
    out=[]
    while k<len(starts) and len(out)<maxt:
        t=one(starts[k]); out.append(t)
        if t[2].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
def show(fa,name=''):
    b=body(fa)
    if b is None: print('\n=== %s NOT START'%hex(fa)); return None
    print('\n=== %s %s %d 条 [%s,%s) %s'%(name,hex(fa),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1]),byt(fa,12).hex()))
    for a,sz,mn,ops in b: print('   %s %-14s %s'%(hex(a),mn,ops))
    return b
print('=== MSVC RTTI 链 ===')
for vt in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4):
    col=dw(vt-4)
    print('\n#### vftable %s  COL=%s  sec=%s'%(hex(vt),hex(col),sec_of(col) if col else None))
    if col==0 or sec_of(col) is None: print('   no RTTI'); continue
    try:
        sig,off,ncd,td,rcd=struct.unpack_from('<5I',DATA,f2o(col))
        print('   COL.sig=%s off=%d cdOff=%s td=%s chd=%s'%(hex(sig),off,hex(ncd),hex(td),hex(rcd)))
        pn,sz2=struct.unpack_from('<2I',DATA,f2o(td))
        print('   TypeDescriptor vftbl=%s spare=%s name=%r'%(hex(pn),sz2,cstr(td+8,120)))
        if rcd: print('   ClassHierarchy: %s %r'%(hex(rcd),cstr(rcd+0x10,120)))
    except Exception as e: print('   ERR',e)
show(0x6f1357,'C 0x6f1357')
show(0x6f1595,'D 0x6f1595')
show(0x410800,'BASE 0x410800')
