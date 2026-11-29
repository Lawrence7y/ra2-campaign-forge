# -*- coding: utf-8 -*-
"""R217 v6：F5 0x7ccb2e specifier 分派树 —— 统一符号模型。
符号：eax 保存「入口字符 c 减去累计常数 D」，即 eax = c - D。
分支条件只可能来自两类「最近一次写标志位」的指令：
   (a) cmp eax, K        -> 分支判 eax == K  -> c == K + D
   (b) 以 eax 为目的的 ALU（sub/add/dec/inc/and/or/xor/neg/not/shl/shr/test 等）
       它已经把 D 更新为 D'，其零标志判「结果 == 0」-> c == 0 + D'
其余写标志位指令（test al,al 之外的寄存器、cmp 其它操作数）一律把谓词标记为无效（pred=None）。
反控：
  C1 结算成功的 je 站点数 >= 20
  C2 je 字符码互异
  C3 谓词无效却出现在 je/jne 上的站点数必须为 0
  C4 je 目标地址互异
  C5 字符码集合内不得含 < 0x20 的控制字符
  C6 结算出的字符码上限必须 <= 0x7f（ASCII 说明符）"""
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
ALU_Z={'sub','add','dec','inc','and','or','xor','neg','not','shl','shr','sar','sal','imul','adc','sbb'}
PREDG=[None]
_KEEP=[None]
def upd(i,D):
    _KEEP[0]=PREDG[0]
    """返回 (D', pred)  pred=(K|None) 表示本条之后可直接用于结算的 K"""
    m=i.mnemonic; o=i.op_str; ops=i.operands
    dst=o.split(',')[0].strip()
    if m=='movsx' and dst=='eax': return 0,None
    if m=='cmp':
        if dst=='eax' and len(ops)>1 and ops[1].type==2: return D,ops[1].imm
        return D,None
    if m in ALU_Z and dst=='eax':
        nD=D
        if D is None:
            nD=None
        elif m=='sub' and len(ops)>1 and ops[1].type==2: nD=D+ops[1].imm
        elif m=='add' and len(ops)>1 and ops[1].type==2: nD=D-ops[1].imm
        elif m=='dec': nD=D+1
        elif m=='inc': nD=D-1
        elif m in ('and','or','xor','neg','not','shl','shr','sar','sal','imul','adc','sbb'):
            nD=None
        # 零标志基于结果，而结果 = c - nD  => c == nD  => K=0
        return nD, (0 if nD is not None else None)
    if m in ('push','cdq','nop','int3','leave'):
        return D,_KEEP[0]
    if m in ('mov','lea','movzx','pop','test') and dst=='eax':
        return None,None
    if m=='test':
        t2=[x.type for x in ops]
        if dst=='eax' and len(ops)>1 and ops[1].type==1 and ops[1].mem.base==0 and ops[1].mem.disp==0:
            return D,0
        return D,None
    if m=='cmp': return D,None
    return D,None
pairs=[]; unsafe=[]
seen=set()
work=[(0x7ccb2e,None,None)]
while work:
    a,D,PRED=work.pop()
    while a in BODY:
        st=(a,D,PRED)
        if st in seen: break
        seen.add(st)
        i=BODY[a]; nxt=i.address+i.size; m=i.mnemonic; o=i.op_str
        if m.startswith('ret') or m in ('int3','hlt'): break
        if m in ('je','jne','jg','jge','jl','jle'):
            t=i.operands[0]
            if t.type!=2: break
            ch=None
            if PRED is not None and D is not None: ch=(PRED+D)&0xffffffff
            elif PRED is not None: unsafe.append((a,'D=None'))
            else: unsafe.append((a,'pred=None'))
            if PRED is not None: pairs.append((a,m,ch,t.imm,D,PRED))
            work.append((t.imm,D,None))
            # jcc 不写标志位：谓词在 fallthrough 上继续有效
            a=nxt; continue
        if m=='jmp':
            t=i.operands[0]
            if t.type==2: work.append((t.imm,D,PRED)); break
            work.append((0,None,None)); break
        PREDG[0]=PRED
        D,PRED=upd(i,D)
        a=nxt
print('states=%d pairs=%d unsafe=%d'%(len(seen),len(pairs),len(unsafe)))
print('--- 结算表（按地址）---')
for site,m,ch,tgt,D,PRED in sorted(pairs,key=lambda r:r[0]):
    disp=('%r'%chr(ch)) if ch is not None and 32<=ch<127 else ('0x%02x'%ch if ch is not None else 'None')
    print('  0x%x %-4s K=0x%-3x D=%-5s -> char=%-8s jmp 0x%x'%(site,m,PRED,str(D),disp,tgt))
je=[r for r in pairs if r[1]=='je']
chars=[r[2] for r in je if r[2] is not None]
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
ck('C1 je 结算数>=25',len(je)>=25,'%d'%len(je))
ck('C2 je 字符互异',len(chars)==len(set(chars)),'%d/%d'%(len(chars),len(set(chars))))
ck('C3 unsafe=0',len(unsafe)==0,'%d %s'%(len(unsafe),unsafe[:4]))
ck('C4 je 目标互异',len({r[3] for r in je})==len(je),'%d/%d'%(len({r[3] for r in je}),len(je)))
ck('C5 无控制字符',all(c>=0x20 for c in chars),'%d'%len(chars))
ck('C6 全 ASCII',all(c<=0x7f for c in chars),'max=0x%x'%max(chars) if chars else 'na')
json.dump({'pairs':[[p[0],p[1],p[2],p[3],p[4],p[5]] for p in pairs],
           'je_chars':sorted(set(chars)),'unsafe':[[a,b] for a,b in unsafe]},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v6_switch.json','w'),indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
print('je 字符集(%d): %s'%(len(set(chars)),''.join(chr(c) for c in sorted(set(chars)))))
