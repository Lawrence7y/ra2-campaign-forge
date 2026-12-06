# -*- coding: utf-8 -*-
"""R212: (a) 0x6be0cb 可达性判定（边表法） (b) push 9 / R6009 宿主函数定位"""
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def walk(start,limit=40000):
    """返回 (visited dict, edges dict) : 只在已访问块内推进，不因重复地址 break"""
    todo=[start]; vis={}; edges={}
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
vis=walk(0x6bb9a0)
print('WinMain 0x6bb9a0 visited=%d ; 0x6be0bc in=%s 0x6be0cb in=%s 0x6be14e in=%s'%(len(vis),0x6be0bc in vis,0x6be0cb in vis,0x6be14e in vis))
ks=sorted(vis); end=ks[-1]+vis[ks[-1]].size
print(' body=%dB end=%08x ins=%d'%(end-0x6bb9a0,end,len(vis)))
print('== 0x6be0b8..0x6be0d0 是否在 visited 内逐条 ==')
for a in range(0x6be0b6,0x6be0d2):
    print('  %08x %s'%(a,'IN' if a in vis else '--'))
print('== R6009 site hosts: 宽窗向前找序言并验证覆盖 ==')
targets=(0x7d5b0e,0x7d5b3d,0x7d5bdf,0x7d7ed4,0x7dabe8)
for s in targets:
    cands=[]
    for back in range(s-1, max(s-0x9000,lo), -1):
        o=X.r2o(back)
        if o is None: continue
        if R[o:o+3]==b'\x55\x8b\xec' or R[o:o+3]==b'\x6a\xff\x68':
            cands.append(back)
            if len(cands)>=3: break
    print(' site %08x cands=%s'%(s,[hex(c) for c in cands]))
    for c in cands:
        v=walk(c)
        if s in v:
            ks2=sorted(v); print('   -> host %08x body=%dB ins=%d'%(c,ks2[-1]+v[ks2[-1]].size-c,len(v))); break
