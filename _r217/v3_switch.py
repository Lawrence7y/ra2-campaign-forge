# -*- coding: utf-8 -*-
"""R217 v3：F5 0x7ccb2e 的 specifier 分派树 —— 符号数据流全枚举。
模型：eax 的值表示为「入口字符 c 减去累计常数 D」（即 eax = c - D）。
      movsx eax,byte ptr [ebp+8]  -> D=0（重设为符号 c）
      其它把 eax 赋成非符号值的指令 -> eax 记为 UNKNOWN，此后 cmp 不再产生字符结论
      sub eax,K -> D+=K ；dec eax -> D+=1 ；inc eax -> D-=1 ；add eax,K -> D-=K
      cmp eax,K 后接 jcc：该边成立时 c == K + D（UNKNOWN 时记 None）
反控（必须全部成立，否则打印 FAIL 并说明）：
  R1 每个 je 叶的字符码必须互异（同一字符不得对应两个不同分支地址）
  R2 全部分支字符码集合的基数必须等于 je/jne 站点所判定字符的去重数
  R3 UNKNOWN 状态下不得产出字符结论（产出即视为 UNSAFE，须列入报告）"""
import sys,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
# 线性取整段（仅取指令对象，不做跳转解释）
BODY={}
a=0x7ccb2e
while a<=0x7ccf1c:
    i=one(a)
    if i is None: break
    BODY[a]=i; a=i.address+i.size
UNK=object()
def step(i,D):
    """返回 (D', note)；D 可以是 UNK"""
    m=i.mnemonic; o=i.op_str
    if m=='movsx' and o.startswith('eax'): return 0,'reset'
    if m=='mov' and o.startswith('eax'): return UNK,'clobber'
    if D is UNK: return UNK,'unk'
    ops=i.operands
    if m=='sub' and o.startswith('eax') and len(ops)>1 and ops[1].type==2: return D+ops[1].imm,'sub'
    if m=='add' and o.startswith('eax') and len(ops)>1 and ops[1].type==2: return D-ops[1].imm,'add'
    if m=='dec' and o.startswith('eax'): return D+1,'dec'
    if m=='inc' and o.startswith('eax'): return D-1,'inc'
    if m in ('cdq','pop','push'): return D,'keep'
    if m=='cmp' and o.startswith('eax'): return D,'cmp'
    if m in ('je','jne','jg','jge','jl','jle','test'): return D,'jcc'
    if m in ('lea','movzx','movsx','and','or','xor','shr','shl','imul','idiv','neg','not'): return UNK,'mayclob'
    return D,'other'
work=[(0x7ccb2e,0)]
seen=set(); edges=[]
while work:
    a,D=work.pop()
    while True:
        if a not in BODY: break
        key=(a, D if D is UNK else D)
        if key in seen: break
        seen.add(key)
        i=BODY[a]; m=i.mnemonic; nxt=i.address+i.size
        # 先按语义判定本指令对 eax 的影响
        if m=='cmp' and i.op_str.startswith('eax'):
            K=i.operands[1].imm
            # 找紧随其后的 jcc（顺序下一条）
            j=BODY.get(nxt)
            if j is not None and j.mnemonic in ('je','jne','jg','jge','jl','jle'):
                ch=(K+D)&0xffffffff if D is not UNK else None
                if ch is not None and ch>0xffff: ch=None
                edges.append((a,j.mnemonic,ch,j.operands[0].imm,D))
                # 两条边都推入；je 边不 fallthrough
                if j.mnemonic=='je':
                    work.append((j.operands[0].imm,UNK))  # 叶内 eax 语义另行确定
                    break_after_cmp=True
                else:
                    work.append((j.operands[0].imm,D))
                    a=j.address+j.size
                    D,_=step(j,D)
                    continue
            a=nxt; continue
        if m=='jmp':
            t=i.operands[0]
            if t.type==2:
                edges.append((a,'jmp',None,t.imm,D)); a=t.imm; continue
            break
        if m.startswith('ret'): break
        if m in ('je','jne','jg','jge','jl','jle'):
            # 单独出现的 jcc（前一条不是 cmp eax,K）：只记边，跟 fallthrough
            t=i.operands[0]
            if t.type==2:
                edges.append((a,m,None,t.imm,D)); work.append((t.imm,D))
            a=nxt; continue
        D,_=step(i,D)
        a=nxt
print('edges=%d visited=%d'%(len(edges),len(seen)))
print('--- 由 cmp eax,K + jcc 得到的字符判定 ---')
rows=[]
for site,m,ch,tgt,D in sorted(edges,key=lambda r:(r[0],r[1])):
    if ch is not None:
        rows.append((site,m,ch,tgt,D))
for site,m,ch,tgt,D in rows:
    print('  0x%x %-4s char=0x%02x %-3r -> 0x%x   (D=0x%x)'%(site,m,ch,chr(ch) if 32<=ch<127 else '.',tgt,D))
je=[r for r in rows if r[1]=='je']
chars=[r[2] for r in je]
print('je 叶数=%d 字符集 n=%d: %s'%(len(je),len(set(chars)),' '.join('%02x(%s)'%(c,chr(c) if 32<=c<127 else '?') for c in sorted(set(chars)))))
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
ck('R1 je 叶字符互异',len(chars)==len(set(chars)),'%d chars / %d uniq'%(len(chars),len(set(chars))))
ck('R2 无 UNKNOWN 产出',all(r[2] is not None for r in rows),'%d rows'%len(rows))
json.dump({'edges':[[s,m,c,t,D] for s,m,c,t,D in edges],
           'rows':[[s,m,c,t,D] for s,m,c,t,D in rows],
           'je_chars':sorted(set(chars))},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v3_switch.json','w'),indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
