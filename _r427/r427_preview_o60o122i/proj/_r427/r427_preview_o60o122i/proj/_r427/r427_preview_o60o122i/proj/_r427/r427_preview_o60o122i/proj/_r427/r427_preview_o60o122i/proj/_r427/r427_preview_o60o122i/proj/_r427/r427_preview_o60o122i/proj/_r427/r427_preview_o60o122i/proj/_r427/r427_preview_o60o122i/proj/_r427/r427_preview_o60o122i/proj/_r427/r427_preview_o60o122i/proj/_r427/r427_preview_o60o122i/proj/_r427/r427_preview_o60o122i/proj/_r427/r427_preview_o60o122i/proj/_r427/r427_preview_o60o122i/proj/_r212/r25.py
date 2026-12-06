# -*- coding: utf-8 -*-
"""R212: __setenvp 宿主定位（0x7d5b0e/0x7d5b3d 所在函数入口），用反向线性对齐链覆盖法"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def walk(start,limit=40000):
    todo=[start]; vis={}
    while todo and len(vis)<limit:
        a=todo.pop()
        if a in vis or not(lo<=a<hi): continue
        for i in X.md_d.disasm(R[X.r2o(a):X.r2o(a)+4096],a):
            if i.address in vis: break
            vis[i.address]=i; m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
                break
            if m.startswith('j'):
                t=i.operands[0].imm if i.operands and i.operands[0].type==2 else None
                if t and lo<=t<hi: todo.append(t)
    return vis
# 线性对齐链：从 0x7d5400 起顺序解码，收集指令边界
base=0x7d5300
chain={}
for i in X.md_d.disasm(R[X.r2o(base):X.r2o(0x7d5c20)],base):
    chain[i.address]=i
ends=set(a+i.size for a,i in chain.items())
heads=[a for a in chain if (a-2 not in chain and a-1 not in chain)] # 无前驱 = 块首
print('linear ins=%d'%len(chain))
for s in (0x7d5b0e,0x7d5b3d,0x7d5bdf,0x7d7ed4,0x7dabe8):
    print(' site %08x is_ins=%s'%(s,s in chain))
print('== 连续块回溯：从 site 向前走，遇无条件 jmp/ret 停，记录链首 ==')
def back_chain(site):
    a=site; seen=[]
    while a in chain:
        i=chain[a]; seen.append(a)
        prev=[p for p in (a-1,a-2,a-3,a-4,a-5,a-6,a-7) if p in chain and p+chain[p].size==a]
        if not prev: break
        p=prev[0]
        if chain[p].mnemonic.startswith('jmp') or chain[p].mnemonic.startswith('ret'):
            break
        a=p
    return min(seen)
for s in (0x7d5b0e,0x7d5b3d):
    h=back_chain(s); print('  site %08x chain_head=%08x'%(s,h))
print('== 逐条 0x7d54c0..0x7d5500 (0x7d544a 后续) 与 0x7d5a20..0x7d5a40 ==')
for a in sorted(x for x in chain if 0x7d5a20<=x<0x7d5a40 or 0x7d5b60<=x<0x7d5b80):
    i=chain[a]; print('   %08x %-9s %s'%(a,i.mnemonic,i.op_str))
v=walk(0x7d544a); print('0x7d544a ins=%d covers:',len(v),[hex(s) for s in (0x7d5b0e,0x7d5b3d) if s in v])
