# -*- coding: utf-8 -*-
"""R217 v7：F5 0x7ccb2e 说明符分派树 —— 修正 C3 口径（区别「说明符比较」与「数据比较」）。
v6 的 8 条 unsafe 全部是叶子体/分支体里的数据比较（test edx,edx / test ecx,ecx /
cmp ecx,esi / cmp edx,esi / cmp dword [0xb78bac],0 / cmp dword [eax+8],0xb），
不是说明符比较。本条判据把「最近一次写标志位的比较指令文本」一起携带，
在 jcc 处若谓词已失效，则按该文本是否含 eax 分类：含 eax 记 DEFECT，不含记 DATA。
反控：
  D1 DEFECT 数 == 0
  D2 DATA 条数 == 8（实测值，若不同按实测写并说明）
  D3 判定字符(je 叶) 互异
  D4 判定字符数 + jne 落体字符数 == 说明符总数，且集合内无重复
  D5 说明符总数 == 23"""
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
def upd(i,D,PRED,LAST):
    m=i.mnemonic; o=i.op_str; ops=i.operands
    dst=o.split(',')[0].strip()
    if m=='movsx' and dst=='eax': return 0,None,LAST
    if m=='cmp':
        LAST='cmp '+o
        if dst=='eax' and len(ops)>1 and ops[1].type==2: return D,ops[1].imm,LAST
        return D,None,LAST
    if m in ('test',):
        LAST='test '+o
        if dst=='eax' and len(ops)>1 and ops[1].type==1 and ops[1].mem.base==0 and ops[1].mem.disp==0:
            return D,0,LAST
        return D,None,LAST
    if m in ALU_Z and dst=='eax':
        LAST='%s eax'%m
        nD=None if D is None else D
        if D is None: nD=None
        elif m=='sub' and len(ops)>1 and ops[1].type==2: nD=D+ops[1].imm
        elif m=='add' and len(ops)>1 and ops[1].type==2: nD=D-ops[1].imm
        elif m=='dec': nD=D+1
        elif m=='inc': nD=D-1
        else: nD=None
        return nD,(0 if nD is not None else None),LAST
    if m in ('push','cdq','nop','leave','int3'): return D,PRED,LAST
    if dst=='eax': return None,None,LAST
    return D,PRED,LAST
pairs=[];defect=[];data=[]
seen=set(); work=[(0x7ccb2e,None,None,'entry')]
while work:
    a,D,PRED,LAST=work.pop()
    while a in BODY:
        st=(a,D,PRED)
        if st in seen: break
        seen.add(st)
        i=BODY[a]; nxt=i.address+i.size; m=i.mnemonic; o=i.op_str
        if m.startswith('ret') or m in ('int3','hlt'): break
        if m in ('je','jne','jg','jge','jl','jle'):
            t=i.operands[0]
            if t.type!=2: break
            if PRED is not None and D is not None:
                pairs.append((a,m,(PRED+D)&0xffffffff,t.imm,LAST))
            else:
                # 分类：只有当比较的操作数**直接**是 eax（cmp eax,K / ALU eax / test eax,[mem]）
                # 才记 DEFECT；eax 仅出现在内存操作数里（dword ptr [eax+N]）属对数据的比较，记 DATA
                direct = LAST.startswith(('cmp eax,','test eax','sub eax','add eax','dec eax','inc eax',
                                          'and eax','or eax','xor eax','shl eax','shr eax'))
                (defect if direct else data).append((a,m,LAST))
            work.append((t.imm,D,None,LAST))
            a=nxt; continue
        if m=='jmp':
            t=i.operands[0]
            if t.type==2: work.append((t.imm,D,PRED,LAST)); break
            work.append((0,None,None,LAST)); break
        D,PRED,LAST=upd(i,D,PRED,LAST)
        a=nxt
je=[p for p in pairs if p[1]=='je']
jne=[p for p in pairs if p[1]=='jne']
jchars=sorted({p[2] for p in je})
# jne 落体字符：jne 跳 default，故不跳（=等于该字符）时走 fallthrough 体 ⇒ 该字符被处理
nchars=sorted({p[2] for p in jne})
allch=sorted(set(jchars)|set(nchars))
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
ck('D1 DEFECT=0',len(defect)==0,'%d %s'%(len(defect),[(hex(a),m,l) for a,m,l in defect[:5]]))
ck('D2 DATA==8',len(data)==8,'%d %s'%(len(data),[hex(x[0]) for x in data]))
ck('D3 je 字符互异',len(jchars)==len(je),'%d/%d'%(len(jchars),len(je)))
ck('D4 全集无重复',len(allch)==len(jchars)+len(nchars),'je=%d jne=%d all=%d'%(len(jchars),len(nchars),len(allch)))
ck('D5 说明符总数==23（je19+jne4）',len(allch)==23,'%d'%len(allch))
ck('D6 全可打印 ASCII',all(0x20<c<0x7f for c in allch),'max=0x%x'%max(allch))
print('pairs=%d je=%d jne=%d defect=%d data=%d states=%d'%(len(pairs),len(je),len(jne),len(defect),len(data),len(seen)))
print('说明符全集 (%d): %s'%(len(allch),''.join(chr(c) for c in allch)))
print('  je 叶 (%d): %s'%(len(jchars),''.join(chr(c) for c in jchars)))
print('  jne 落体 (%d): %s'%(len(nchars),''.join(chr(c) for c in nchars)))
print('  数据比较 %d: %s'%(len(data),' '.join('0x%x[%s]'%(a,l) for a,m,l in data)))
json.dump({'je':[[p[0],p[2],p[3]] for p in je],'jne':[[p[0],p[2]] for p in jne],
           'jchars':jchars,'nchars':nchars,'data':[[a,m,l] for a,m,l in data],
           'defect':[[a,m,l] for a,m,l in defect]},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v7_switch_final.json','w'),indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
