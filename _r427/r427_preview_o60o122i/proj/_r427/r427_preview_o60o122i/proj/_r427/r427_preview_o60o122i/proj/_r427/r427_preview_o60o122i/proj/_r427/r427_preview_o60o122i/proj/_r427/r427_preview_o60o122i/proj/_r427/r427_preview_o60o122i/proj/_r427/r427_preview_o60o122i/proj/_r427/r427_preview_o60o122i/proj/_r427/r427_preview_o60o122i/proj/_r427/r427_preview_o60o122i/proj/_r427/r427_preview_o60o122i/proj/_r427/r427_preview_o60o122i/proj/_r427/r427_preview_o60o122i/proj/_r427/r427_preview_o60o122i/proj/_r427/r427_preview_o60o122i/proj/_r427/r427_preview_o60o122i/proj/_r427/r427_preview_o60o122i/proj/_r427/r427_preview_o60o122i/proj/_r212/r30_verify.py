# -*- coding: utf-8 -*-
"""R212 主会话复算审计两条口径：C6 伪条目计数 / C13 指令字节和"""
import sys,struct,json
sys.path.insert(0,'_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
CH=64*1024
tot=0; bytes_ins=0; pseu=0
for a in range(lo,hi,CH):
    b=min(a+CH,hi); o=X.r2o(a)
    for off,size,mn,op in X.md_l.disasm_lite(R[o:o+(b-a)],a):
        tot+=1; bytes_ins+=size
        if mn=='.byte': pseu+=1
print('C6 复算: decode entries=%d  pseudo(.byte)=%d  pure_ins=%d  sum_bytes=%d  span=%d'%(tot,pseu,tot-pseu,bytes_ins,hi-lo))
# C13：WinMain CFG 指令字节和
def walk(start,limit=60000):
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
v=walk(0x6bb9a0); ks=sorted(v)
print('C13 复算: ins=%d  sum_bytes=%d  span=%08x..%08x=%d  max_end=%08x'%(
   len(v),sum(v[a].size for a in ks),ks[0],ks[-1],ks[-1]-ks[0],ks[-1]+v[ks[-1]].size))
# C10 复算：对齐链
C=json.load(open('_r212/r4_calls.json'))['calls']
p9=[]
for s in C.get('0x7cd917',[]):
    best=None
    for st in range(s-1,max(s-28,0x401000)-1,-1):
        ins=list(X.md_d.disasm(R[X.r2o(st):X.r2o(s)+16],st))
        ok=any(i.address==s for i in ins)
        if ok:
            prev=[i for i in ins if i.address+i.size==s]
            if prev: best=prev[-1]; break
    if best and best.mnemonic=='push' and best.op_str=='9': p9.append(s)
print('C10 复算: push 9 站点=%d %s'%(len(p9),[hex(x) for x in p9]))
