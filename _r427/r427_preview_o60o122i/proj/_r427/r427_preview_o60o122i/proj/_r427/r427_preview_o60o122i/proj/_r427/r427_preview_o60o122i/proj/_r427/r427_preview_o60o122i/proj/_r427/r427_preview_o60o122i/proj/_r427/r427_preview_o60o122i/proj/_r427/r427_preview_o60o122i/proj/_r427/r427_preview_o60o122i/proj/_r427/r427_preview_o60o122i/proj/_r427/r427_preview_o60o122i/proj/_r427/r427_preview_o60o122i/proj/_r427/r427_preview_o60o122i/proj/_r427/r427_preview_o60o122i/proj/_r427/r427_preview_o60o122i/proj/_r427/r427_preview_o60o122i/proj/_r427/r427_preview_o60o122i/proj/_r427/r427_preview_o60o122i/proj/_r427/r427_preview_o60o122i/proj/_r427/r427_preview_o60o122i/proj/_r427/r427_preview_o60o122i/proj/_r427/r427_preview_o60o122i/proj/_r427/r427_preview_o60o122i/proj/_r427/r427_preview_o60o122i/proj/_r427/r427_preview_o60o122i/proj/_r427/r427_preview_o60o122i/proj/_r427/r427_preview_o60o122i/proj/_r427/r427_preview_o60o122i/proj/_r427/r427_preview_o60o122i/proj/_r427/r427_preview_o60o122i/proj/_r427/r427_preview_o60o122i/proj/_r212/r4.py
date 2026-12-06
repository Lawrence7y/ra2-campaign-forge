# -*- coding: utf-8 -*-
"""R212 主会话复算：全 .text 线性扫（<=64KB 分块 disasm_lite）收集 E8 目标 + imm32 引用；fatal 站点普查"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
CH=64*1024
calls={}   # target -> [sites]
nins=0
offs=list(range(lo,hi,CH))
for a in offs:
    b=min(a+CH,hi); o=X.r2o(a)
    for off,size,mn,op in X.md_l.disasm_lite(R[o:o+(b-a)],a):
        nins+=1
        if mn=='call' and op.startswith('0x'):
            t=int(op,16); calls.setdefault(t,[]).append(off)
print('linear ins=%d chunks=%d'%(nins,len(offs)))
# imm32 引用（全文件 dword == target）
def immrefs(va):
    pat=struct.pack('<I',va); out=[]
    i=R.find(pat)
    while i>=0:
        if i%4==0:
            # 转 VA
            va2=None
            for nm,s in (X.SECS.items() if isinstance(X.SECS,dict) else []):
                pass
            out.append(i)
        i=R.find(pat,i+1)
    return out
targets=[0x7d3482,0x7d386a,0x7d36ac,0x7d36d5,0x7d3679,0x7d5f31,0x7d362f,0x7c9430,0x7d3374,0x7d9fac,0x7dc1aa,0x7cd917]
print('== E8 call sites (linear) ==')
for t in targets:
    print('%08x n=%d %s'%(t,len(calls.get(t,[])),' '.join('%08x'%s for s in calls.get(t,[])[:30])))
print('== push imm / imm32 dword refs (raw, 4-aligned file offsets only) ==')
for t in targets:
    pat=struct.pack('<I',t); hits=[]
    i=R.find(pat)
    while i>=0:
        if i%4==0: hits.append(i)
        i=R.find(pat,i+1)
    print('%08x raw4aligned=%d offs=%s'%(t,len(hits),' '.join('%x'%(h) for h in hits[:12])))
json.dump({'nins':nins,'calls':{hex(k):v for k,v in calls.items()}},open('_r212/r4_calls.json','w'))
# fatal 站点：push imm; call 0x7d5f31  —— 用 calls[] 反查，再回解前一条指令
fatal=calls.get(0x7d5f31,[])
print('== fatal(0x7d5f31) call sites = %d =='%len(fatal))
for s in fatal:
    o=X.r2o(s); win=R[o-16:o]
    ins=list(X.md_d.disasm(win,s-16)) if False else []
    # 反解前 8 字节两条
    prev=list(X.md_d.disasm(R[X.r2o(s)-10:X.r2o(s)],s-10))
    print('  site %08x prev=%s'%(s,' ; '.join('%s %s'%(i.mnemonic,i.op_str) for i in prev[-2:])))
