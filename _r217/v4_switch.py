# -*- coding: utf-8 -*-
"""R217 v4：F5 0x7ccb2e specifier 分派树 —— 先求每地址的 eax 符号偏移，再配对 cmp/jcc。
模型：eax = 入口字符 c - D。movsx eax,byte ptr [ebp+8] 把 D 重设为 0。
      其它写 eax 的指令把 D 置 UNK（此后该路径不再产出字符结论）。
      同一地址上出现两个不同 D 时，取 UNK 并在报告里列出冲突地址。
配对规则：jcc 站点只看它**紧邻的前一条**指令是否为 cmp eax,K（这是编译器为该分支生成的比较）。
反控：
  C1 配对成功的 je 站点数 >= 20（少于则该函数不是纯字符 switch，须如实报告）
  C2 配对得到的字符码集合内 je 目标地址互异
  C3 UNK 路径产出的字符结论条数必须为 0"""
import sys,json,collections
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
UNK=None
def eff(i,D):
    m=i.mnemonic; o=i.op_str; ops=i.operands
    if m=='movsx' and o.startswith('eax,'): return 0
    if m in ('mov','lea','movzx','pop','and','or','xor','shr','shl','imul','idiv','neg','not','adc','sbb') and o.split(',')[0].strip()=='eax':
        return UNK
    if D is None: return None
    if m=='sub' and o.startswith('eax,') and len(ops)>1 and ops[1].type==2: return D+ops[1].imm
    if m=='add' and o.startswith('eax,') and len(ops)>1 and ops[1].type==2: return D-ops[1].imm
    if m=='dec' and o=='eax': return D+1
    if m=='inc' and o=='eax': return D-1
    if m=='cdq': return D
    return D
# 数据流：地址 -> D（None 表示 UNK）
Dof={}; conf=[]
work=[0x7ccb2e]
Dof[0x7ccb2e]=UNK
while work:
    a=work.pop()
    D=Dof[a]
    while a in BODY:
        i=BODY[a]; nxt=i.address+i.size
        if a in Dof and Dof[a]!=D:
            if Dof[a] is not None or D is not None:
                conf.append((a,Dof[a],D)); Dof[a]=None; D=None
        else:
            Dof[a]=D
        m=i.mnemonic
        if m.startswith('ret'): break
        if m=='jmp':
            t=i.operands[0]
            if t.type==2:
                if t.imm not in Dof: Dof[t.imm]=D; work.append(t.imm)
            break
        if m in ('je','jne','jg','jge','jl','jle'):
            t=i.operands[0]
            if t.type==2:
                if t.imm not in Dof: Dof[t.imm]=D; work.append(t.imm)
        D=eff(i,D)
        a=nxt
print('BODY=%d  Dof=%d  conflicts=%d'%(len(BODY),len(Dof),len(conf)))
for c in conf[:10]: print('   conflict 0x%x %s vs %s'%(c[0],c[1],c[2]))
# 配对
pairs=[]
addrs=sorted(BODY)
prev=None
for a in addrs:
    i=BODY[a]
    if i.mnemonic in ('je','jne','jg','jge','jl','jle') and prev is not None:
        p=BODY[prev]
        if p.mnemonic=='cmp' and p.op_str.startswith('eax,') and p.operands[1].type==2:
            D=Dof.get(p.address,UNK)
            K=p.operands[1].imm
            ch=None if D is None else (K+D)&0xffffffff
            pairs.append((p.address,a,i.mnemonic,ch,i.operands[0].imm,D))
    prev=a
print('--- cmp eax,K + jcc 配对 %d 条 ---'%len(pairs))
for pa,sa,m,ch,tgt,D in pairs:
    print('   cmp@0x%x  %-4s@0x%x  char=%s -> 0x%x  D=%s'%(
        pa,m,sa,('%r(0x%02x)'%(chr(ch),ch)) if ch is not None and 32<=ch<127 else str(ch),tgt,D))
je=[r for r in pairs if r[2]=='je']
chars=[r[3] for r in je]
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
ck('C1 配对 je 站点 >= 20',len(je)>=20,'%d'%len(je))
ck('C2 je 字符互异',len(chars)==len(set(chars)),'%d/%d'%(len(chars),len(set(chars))))
ck('C3 无 UNK 产出字符',all(r[3] is not None for r in pairs),'%d'%len(pairs))
ck('C4 je 目标互异',len({r[4] for r in je})==len(je),'%d/%d'%(len({r[4] for r in je}),len(je)))
json.dump({'pairs':[[p[0],p[1],p[2],p[3],p[4]] for p in pairs],
           'je_chars':sorted(set(c for c in chars if c is not None)),
           'conflicts':[[c[0],str(c[1]),str(c[2])] for c in conf]},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v4_switch.json','w'),indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
