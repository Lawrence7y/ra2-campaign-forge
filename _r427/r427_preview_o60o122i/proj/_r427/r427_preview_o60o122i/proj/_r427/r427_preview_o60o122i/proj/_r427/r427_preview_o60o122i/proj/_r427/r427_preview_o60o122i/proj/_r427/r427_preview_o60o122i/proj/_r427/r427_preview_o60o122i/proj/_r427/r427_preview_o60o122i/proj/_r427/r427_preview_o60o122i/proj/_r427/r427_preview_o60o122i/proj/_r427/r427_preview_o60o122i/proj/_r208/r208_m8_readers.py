# -*- coding: utf-8 -*-
"""R208 m8：读者函数体（0x7bd6b0/0x7bd9e9/0x7be670/0x7c3710）+ 0x410800 基类 ctor + 0x6f06e0 的全部调用者"""
import sys, struct, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=120):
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
def ins(a):
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))[0]; return (a,sz,g.mnemonic,g.op_str)
def body(fa,maxt=400):
    k=IDX.get(fa)
    if k is None: return None
    out=[]
    while k<len(starts) and len(out)<maxt:
        t=ins(starts[k]); out.append(t)
        if t[2].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
def show(fa,name='',maxp=90):
    b=body(fa)
    if b is None: print('\n=== %s NOT START'%hex(fa)); return
    print('\n=== %s %s %d 条 [%s,%s) %s'%(name,hex(fa),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1]),byt(fa,12).hex()))
    for a,sz,mn,ops in b[:maxp]:
        mark='  <<<' if ('+ 0xf2]' in ops or '+ 0xf3]' in ops) else ''
        print('   %s %-14s %s%s'%(hex(a),mn,ops,mark))
    if len(b)>maxp: print('   ... 省略 %d 条'%(len(b)-maxp))
for f,n in [(0x410800,'BASE'),(0x7bd6b0,'E'),(0x7bd9e9,'F'),(0x7be670,'G'),(0x7c3710,'H')]:
    show(f,n)
print('\n=== 0x6f06e0 的所有直接到达（call/jmp 目标）===')
print(' '.join(hex(a) for a,mn,t in direct if t==0x6f06e0))
print('\n=== 0x6f1357 / 0x6f1595 到达 ===')
print('0x6f1357:', ' '.join(hex(a) for a,mn,t in direct if t==0x6f1357))
print('0x6f1595:', ' '.join(hex(a) for a,mn,t in direct if t==0x6f1595))
print('0x408080:', ' '.join(hex(a) for a,mn,t in direct if t==0x408080))
print('\n=== 0x6f1357/0x6f1595/0x408080 是否在 vftable 槽 ==="===')
for f in (0x6f1357,0x6f1595,0x408080,0x6f06e0):
    hits=[]
    for n,va,vs,raw,rs in SECS:
        if n not in ('.rdata','.data'): continue
        i=raw
        while True:
            j=DATA.find(struct.pack('<I',f),i,raw+rs)
            if j<0: break
            hits.append(va+IMAGEBASE+(j-raw)); i=j+4
    print(' %s -> %s'%(hex(f),[hex(x) for x in hits[:10]]))
