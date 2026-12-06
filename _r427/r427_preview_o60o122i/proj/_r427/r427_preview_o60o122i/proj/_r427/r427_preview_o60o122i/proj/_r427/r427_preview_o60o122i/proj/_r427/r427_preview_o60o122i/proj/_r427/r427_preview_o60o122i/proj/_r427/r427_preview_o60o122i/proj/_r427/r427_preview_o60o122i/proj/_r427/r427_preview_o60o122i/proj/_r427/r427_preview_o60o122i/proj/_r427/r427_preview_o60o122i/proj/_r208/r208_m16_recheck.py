# -*- coding: utf-8 -*-
"""R208 m16：①0x7bd9e9 是否独立函数（审计 #618 报 0x7bd6b0 体到 0x7bdf72）②0x7be670 内 (f2<<8)|f3 拼键与 0x402/0x404 分派 ③0x408080 调用者真实归属"""
import sys, struct, collections, bisect
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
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
    sz=szs[IDX[a]]; g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))[0]; return (a,g.mnemonic,g.op_str)
print('=== ① 0x7bd9d0..0x7bd9f8 原始字节与指令 ===')
print('  bytes:',byt(0x7bd9c8,64).hex())
i=bisect.bisect_right(starts,0x7bd9c8)-1
for k in range(i,i+14):
    a,mn,ops=ins(starts[k]); print('   %s %-14s %s'%(hex(a),mn,ops))
print(' 0x7bd9e9 in STARTS=',0x7bd9e9 in IDX,' ALIGNED=',0x7bd9e9 in ALIGNED)
# 前一条 ret?
k=IDX[0x7bd9e9]-1
print(' 0x7bd9e9 前一条: %s %s %s'%(hex(starts[k]),ins(starts[k])[1],ins(starts[k])[2]))
print('\n=== ② 0x7be670 内 (f2<<8)|f3 拼键链 ===')
j=bisect.bisect_right(starts,0x7be6b0)-1
while starts[j]<=0x7be730:
    x,mn,ops=ins(starts[j]); print('   %s %-14s %s'%(hex(x),mn,ops)); j+=1
print('\n=== 0x7be670 体边界（ret+填充法）===')
def body(fa,maxt=2000):
    k=IDX.get(fa); out=[]
    while k<len(starts) and len(out)<maxt:
        t=ins(starts[k]); out.append(t)
        if t[1].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
b=body(0x7be670); print(' 0x7be670 体 %d 条 [%s,%s)'%(len(b),hex(b[0][0]),hex(b[-1][0]+ (szs[IDX[b[-1][0]]]))))
b2=body(0x7bd6b0); print(' 0x7bd6b0 体 %d 条 [%s,%s)  末指令 %s %s'%(len(b2),hex(b2[0][0]),hex(b2[-1][0]+szs[IDX[b2[-1][0]]]),b2[-1][1],b2[-1][2]))
b3=body(0x7bd9e9); print(' 0x7bd9e9 体 %d 条 [%s,%s)  末指令 %s %s'%(len(b3),hex(b3[0][0]),hex(b3[-1][0]+szs[IDX[b3[-1][0]]]),b3[-1][1],b3[-1][2]))
print('\n=== ③ 0x408080 三个调用点的最近前驱「ret+填充」函数起点 ===')
def find_start(t,rng=20000):
    best=None
    for cand in starts:
        if cand>t: break
        if cand<t-rng: continue
        i=IDX[cand]
        if i==0: continue
        if DATA[f2o(starts[i-1]):f2o(starts[i-1])+1]==b'\xc3': best=cand
    return best
for c in (0x72073e,0x752311,0x752afc,0x6c2551,0x6f198a,0x6f1a70):
    s=find_start(c); print(' %s -> 函数起点 %s  (体首 %s %s)'%(hex(c),hex(s) if s else None, ins(s)[1] if s else '-', ins(s)[2] if s else '-'))
