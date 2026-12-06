# -*- coding: utf-8 -*-
"""R208 m5：25 站点所属真实函数起点（回扫 + 对齐口径）+ 4 张 vftable 槽位 + word 读面"""
import sys, struct, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=120):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return (DATA[o:e] if e>o else DATA[o:o+n])
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[];wordread=[]
SEL=re.compile(r'\+\s*0xf[23]\]')
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
    if SEL.search(ops): wordread.append((a,mn,ops))
del code
S=set(starts); ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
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
def find_start(target,rng=4096):
    best=None
    for cand in sorted(S):
        if cand>target: break
        if cand<target-rng: continue
        if cand in ALIGNED: best=cand; continue
        i=IDX[cand]
        if i==0: continue
        p=starts[i-1]
        if DATA[f2o(p):f2o(p)+2][:1]==b'\xc3':
            best=cand
    return best
groups={}
for a,mn,ops in wordread:
    s=find_start(a)
    groups.setdefault(s,[]).append((a,mn,ops))
print('=== 站点分组（所属函数起点）===')
for s in sorted(groups,key=lambda x:(x is None,x)):
    print('\n#### 函数 %s  站点 %d'%(hex(s) if s else 'None',len(groups[s])))
    for a,mn,ops in groups[s]: print('   %s %-14s %s'%(hex(a),mn,ops))
print('\n=== 4 张 vftable 槽位 ===')
for vt in (0x7f47d0,0x7f47b4,0x7f47ac,0x7f47a4):
    slots=[]
    a=vt
    while True:
        v=dw(a)
        if sec_of(v)!='.text': break
        slots.append((a,v)); a+=4
        if len(slots)>60: break
    print('\n#### vftable %s  %d 槽  区 %s'%(hex(vt),len(slots),sec_of(vt)))
    for ad,v in slots[:20]: print('   %s -> %s'%(hex(ad),hex(v)))
print('\n=== word ptr [reg+0xf2] 读面 ===')
wr=[(a,mn,ops) for a,mn,ops in wordread if 'word ptr' in ops]
print(' 命中',len(wr))
for a,mn,ops in wr: print('   %s %-14s %s'%(hex(a),mn,ops))
