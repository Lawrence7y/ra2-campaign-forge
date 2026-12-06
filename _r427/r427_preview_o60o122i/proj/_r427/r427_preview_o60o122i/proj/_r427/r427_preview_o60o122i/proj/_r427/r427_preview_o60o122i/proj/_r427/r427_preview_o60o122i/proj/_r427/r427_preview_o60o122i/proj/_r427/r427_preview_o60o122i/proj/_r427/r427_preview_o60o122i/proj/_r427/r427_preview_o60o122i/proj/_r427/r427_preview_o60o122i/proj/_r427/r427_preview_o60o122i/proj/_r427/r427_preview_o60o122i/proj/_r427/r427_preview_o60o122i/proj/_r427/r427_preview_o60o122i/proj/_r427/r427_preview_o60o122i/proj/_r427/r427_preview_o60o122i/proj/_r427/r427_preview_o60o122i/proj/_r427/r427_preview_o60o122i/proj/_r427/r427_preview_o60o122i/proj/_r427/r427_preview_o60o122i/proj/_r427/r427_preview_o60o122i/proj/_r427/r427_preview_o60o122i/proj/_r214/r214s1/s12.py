# -*- coding: utf-8 -*-
"""决定性：.text 内所有引用 0x87c480..0x87c4cc 的指令（含寄存器索引形式）+ 两个空桩体 + 哨兵串。"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
print('=== 哨兵串 ===')
for a in (0x7f9848,0x7f9858):
    print('  0x%x %r'%(a,X.cstr_at(a,16)))
print('=== 空桩体 0x7ce046 / 0x7d6ce7 ===')
for a in (0x7ce046,0x7d6ce7):
    o=X.r2o(a); ins=list(X.md_d.disasm(R[o:o+0x20],a))
    print('  0x%x n=%d:'%(a,len(ins)),['%08x %s %s'%(i.address,i.mnemonic,i.op_str) for i in ins[:6]])
print('=== 引用扫描 0x87c480/0x87c484/0x87c488/0x87c48c/0x87c49c/0x87c4a0/0x87c4a8/0x87c4c4/0x87c4c8 ===')
tgt={0x87c480:'name0',0x87c484:'cur_base',0x87c488:'cb0',0x87c48c:'name1',0x87c490:'cur1',0x87c49c:'cur2?',0x87c4a0:'cb2',0x87c4a4:'name3',0x87c4ac:'cb3',0x87c4c4:'cb5',0x87c4c8:'name6_sentinel'}
hits={}
for base in range(lo,hi,0x10000):
    end=min(base+0x10000,hi); o=X.r2o(base)
    for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
        if '0x87c4' in ops:
            for v in tgt:
                if '0x%x'%v in ops: hits.setdefault(v,[]).append((a,mn,ops))
for v in sorted(tgt):
    hs=hits.get(v,[])
    print('  [%s] 0x%x : %d 处'%(tgt[v],v,len(hs)))
    for h in hs[:8]: print('     %08x %s %s'%h)
