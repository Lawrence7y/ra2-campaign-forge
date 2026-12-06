# -*- coding: utf-8 -*-
"""R208 m34：+0x6c4/+0x6c8/+0x6cc 同簇消费者定位（簇 [0x7be400,0x7c4000)）+ 0x7be940 体
正控：0x7be689/0x7be6ac/0x7be6b2 三写站必须在簇内命中
反控：簇外偏移 0x6f0000 起同口径扫描命中数必须不同（证明簇口径有效）
"""
import sys,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']; T0=T['lo']; T1=T['hi_file']
TGT=set()
off=T0
while off<T1:
    term=min(T1,off+0x10000)
    for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
        if mn in ('call','jmp') and re.match(r'^0x[0-9a-f]+$',op.strip()):
            v=int(op.strip(),16)
            if v and P.where(v)=='.text': TGT.add(v)
    off=term
def body(a,cap=4000):
    o=P.r2o(a); out=[]
    for i in md.disasm(P.RAW[o:o+cap*8],a):
        out.append(i)
        if len(out)>=cap: break
    res=[]
    for k,i in enumerate(out):
        res.append(i)
        if i.mnemonic.startswith('ret'):
            nx=out[k+1] if k+1<len(out) else None
            if nx is None or nx.mnemonic=='nop' or nx.bytes[:1]==b'\xcc' or nx.address in TGT: break
    return res
def cluster(lo,hi,label):
    res={0x6c4:[],0x6c8:[],0x6cc:[]}
    off=lo
    while off<hi:
        term=min(hi,off+0x10000)
        for (a,sz,mn,op) in md.disasm_lite(P.RAW[P.r2o(off):P.r2o(term)],off):
            for d in res:
                if '+ 0x%x]'%d in op: res[d].append((a,mn,op))
        off=term
    print('== 簇 %s [0x%x,0x%x)'%(label,lo,hi))
    for d in (0x6c4,0x6c8,0x6cc):
        print('  +0x%x n=%d'%(d,len(res[d])))
        for a,mn,op in res[d]: print('     %08x %-8s %s'%(a,mn,op))
    return res
A=cluster(0x7be400,0x7c4000,'解码器簇')
B=cluster(0x500000,0x501000,'反控簇 0x500000')
print('CTRL- 反控簇命中合计 =',sum(len(v) for v in B.values()),'（解码器簇 %d）'%sum(len(v) for v in A.values()))
for a in (0x7be688+1,0x7be6ac,0x7be6b2):
    print('CTRL+ %08x in cluster ='%a, any(x[0]==a for v in A.values() for x in v))
# 0x7be940 体
for f in (0x7be940,0x7be82f):
    b=body(f)
    print('== body %08x n=%d [0x%x,0x%x) rets=%d'%(f,len(b),b[0].address,b[-1].address+b[-1].size,sum(1 for i in b if i.mnemonic.startswith('ret'))))
    for i in b:
        if any('+ 0x%x]'%d in i.op_str for d in (0x6c4,0x6c8,0x6cc)): print('    %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
