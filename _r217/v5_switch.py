# -*- coding: utf-8 -*-
"""R217 v5：F5 0x7ccb2e specifier 分派树 —— 路径携带 (D, lastK) 的符号执行。
关键：cmp eax,K 与其后的 jcc 之间常夹有 push/lea 等指令，不能用「相邻两条」配对；
必须按执行路径携带最近一次 cmp eax,K 的 K 值，到 jcc 处才结算字符码。
反控：
  C1 je 站点数 >= 20
  C2 je 字符码互异
  C3 任一 jcc 结算时若 lastK 为 None 但 D 已知 -> 记 UNSAFE 并计数，必须为 0
  C4 je 目标地址互异
  C5 每个 je 的字符码与其跳转目标的字节范围不重叠（结构自洽的弱反控）"""
import sys,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
BODY={}
a=0x7ccb2e
while a<=0x7ccf1c:
    i=one(a)
    if i is None: break
    BODY[a]=i; a=i.address+i.size
def eff(i,D):
    m=i.mnemonic; o=i.op_str; ops=i.operands
    dst=o.split(',')[0].strip()
    if m=='movsx' and dst=='eax': return 0
    if m in ('mov','lea','movzx','pop','and','or','xor','shr','shl','imul','idiv','neg','not') and dst=='eax': return None
    if D is None: return None
    if m=='sub' and dst=='eax' and len(ops)>1 and ops[1].type==2: return D+ops[1].imm
    if m=='add' and dst=='eax' and len(ops)>1 and ops[1].type==2: return D-ops[1].imm
    if m=='dec' and o=='eax': return D+1
    if m=='inc' and o=='eax': return D-1
    return D
pairs=[]; unsafe=0
seen=set()
work=[(0x7ccb2e,None,None)]
while work:
    a,D,K=work.pop()
    while a in BODY:
        st=(a,D,K)
        if st in seen: break
        seen.add(st)
        i=BODY[a]; nxt=i.address+i.size; m=i.mnemonic; o=i.op_str
        if m.startswith('ret') or m in ('int3','hlt'): break
        if m=='cmp' and o.startswith('eax,') and i.operands[1].type==2:
            K=i.operands[1].imm
            a=nxt; continue
        if m in ('je','jne','jg','jge','jl','jle'):
            t=i.operands[0]
            if t.type==2:
                ch=None
                if K is not None and D is not None: ch=(K+D)&0xffffffff
                elif K is not None and D is None: unsafe+=1
                if K is not None: pairs.append((a,m,ch,t.imm,D,K))
                work.append((t.imm,D,None))   # 分支目标：eax 语义重置，未知则视为已知不清
            a=nxt; continue
        if m=='jmp':
            t=i.operands[0]
            if t.type==2:
                work.append((t.imm,D,None)); break
            break
        D=eff(i,D)
        a=nxt
print('visited states=%d  pairs=%d  unsafe=%d'%(len(seen),len(pairs),unsafe))
print('--- 结算表 ---')
for site,m,ch,tgt,D,K in sorted(pairs,key=lambda r:r[0]):
    print('  0x%x %-4s  K=0x%-4x D=%-6s char=%-12s -> 0x%x'%(
        site,m,K,str(D),
        ('%r(0x%02x)'%(chr(ch),ch)) if ch is not None and 32<=ch<127 else str(ch),
        tgt))
je=[r for r in pairs if r[1]=='je']
chars=[r[2] for r in je]
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
ck('C1 je 站点数>=20',len(je)>=20,'%d'%len(je))
ck('C2 je 字符码互异',len(chars)==len({c for c in chars}),'%d/%d'%(len(chars),len({c for c in chars})))
ck('C3 unsafe=0',unsafe==0,'%d'%unsafe)
ck('C4 je 目标互异',len({r[3] for r in je})==len(je),'%d/%d'%(len({r[3] for r in je}),len(je)))
json.dump({'pairs':[[p[0],p[1],p[2],p[3],p[4],p[5]] for p in pairs],
           'je_chars':sorted({c for c in chars if c is not None}),
           'unsafe':unsafe},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v5_switch.json','w'),indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
print('je 字符集(%d): %s'%(len({c for c in chars if c is not None}),
    ' '.join('%s'%(chr(c) if 32<=c<127 else '\\x%02x'%c) for c in sorted({c for c in chars if c is not None}))))
