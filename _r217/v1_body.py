# -*- coding: utf-8 -*-
"""R217 v1（主会话复算）：F4/F5/F6 定体 —— F5 switch 字符集全折叠 + F6 追加器语义 + F4 五参数落点。
口径：有界 CFG；disasm_lite 仅用于全段普查；细节只对命中地址开 detail。
栈参一律按 push/pop/add esp 模拟，不用固定回看窗口。"""
import sys,json,struct,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''):
    (P if c else F).append('%s | %s'%(n,d))
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
def cfg(entry,maxv=40000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if a in seen or not(lo<=a<hi): break
            if len(seen)>maxv: raise RuntimeError('ovf@%x'%a)
            i=one(a)
            if i is None: break
            seen[a]=i
            if i.mnemonic.startswith('ret') or i.mnemonic in ('int3','hlt'): break
            if i.mnemonic=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
                t=i.operands[0]
                if t.type==2: work.append(t.imm)
            a=i.address+i.size
    return seen
def span(s):
    ks=sorted(s); return len(s),ks[-1]+s[ks[-1]].size-ks[0]
def rets(s): return [k for k in sorted(s) if s[k].mnemonic.startswith('ret')]

# ---------- A. F5 0x7ccb2e：specifier switch 字符集折叠 ----------
# 规则：沿 cfg 顺序模拟 eax 的常量算术（movsx 入口字符 -> cmp/jg/je/sub/dec/jne），
# 在每个 'je 目标' 处记录当时 eax 值；该值 + 0x20 关系由实测决定，不预设。
s5=cfg(0x7ccb2e)
n5,b5=span(s5)
print('F5 0x7ccb2e insns=%d bytes=%d rets=%s'%(n5,b5,['0x%x'%r for r in rets(s5)]))
# 收集 F5 内所有 cmp reg,imm 与 sub reg,imm / dec reg / jcc 序列（顺序执行序）
order=sorted(s5)
cmps=[];subs=[];decs=[];jcc=[]
for a in order:
    i=s5[a]
    m=i.mnemonic
    if m.startswith('cmp'):
        cmps.append((a,i.op_str))
    elif m=='sub':
        subs.append((a,i.op_str))
    elif m=='dec':
        decs.append((a,i.op_str))
    elif m in ('je','jne','jg','jge','jl','jle','jmp'):
        jcc.append((a,m,i.op_str))
print('  cmp#=%d sub#=%d dec#=%d jcc#=%d'%(len(cmps),len(subs),len(decs),len(jcc)))
print('  cmp imm set:', ' '.join('%s'%o.split(',')[-1].strip() for a,o in cmps))

# ---------- B. F5 分支目标与调用 ----------
f5calls=collections.OrderedDict()
for a in order:
    i=s5[a]
    if i.mnemonic=='call':
        o=i.operands[0]
        if o.type==2: f5calls.setdefault(o.imm,[]).append(a)
        elif o.type==3: f5calls.setdefault('mem@0x%x'%o.mem.disp,[]).append(a)
print('  F5 calls:', json.dumps({('0x%x'%k if isinstance(k,int) else k):['0x%x'%x for x in v] for k,v in f5calls.items()}))

# ---------- C. F4 0x7cca34 五参数引用 ----------
s4=cfg(0x7cca34); n4,b4=span(s4)
print('F4 0x7cca34 insns=%d bytes=%d rets=%s'%(n4,b4,['0x%x'%r for r in rets(s4)]))
param=collections.defaultdict(list)
for a in sorted(s4):
    i=s4[a]
    for off in (8,0xc,0x10,0x14,0x18):
        if '[ebp + 0x%x]'%off in i.op_str: param[off].append(a)
for off in (8,0xc,0x10,0x14,0x18):
    print('  [ebp+0x%x] sites=%d %s'%(off,len(param[off]),' '.join('0x%x'%x for x in param[off])))
glob=[]
for a in sorted(s4):
    i=s4[a]
    for g in ('0x87c1e0','0x87c590','0xb78ba0','0xb78ba4','0xb78bac','0xb78bb0','0x7e11c8','0x7e11cc','0x7e11d0'):
        if g in i.op_str: glob.append((a,i.mnemonic,i.op_str))
print('  F4 globals:')
for t in glob: print('    0x%x %-10s %s'%t)
# F4 内的 lock/calloc/format 调用目标
f4calls=collections.OrderedDict()
for a in sorted(s4):
    i=s4[a]
    if i.mnemonic=='call':
        o=i.operands[0]
        k=('0x%x'%o.imm) if o.type==2 else ('mem@0x%x'%o.mem.disp if o.type==3 else '?')
        f4calls.setdefault(k,[]).append(a)
print('  F4 calls:', json.dumps({k:['0x%x'%x for x in v] for k,v in f4calls.items()}))

# ---------- D. F6 0x7ccf44 追加器 ----------
s6=cfg(0x7ccf44); n6,b6=span(s6)
print('F6 0x7ccf44 insns=%d bytes=%d rets=%s'%(n6,b6,['0x%x'%r for r in rets(s6)]))
print('  F6 body:')
for a in sorted(s6):
    i=s6[a]; print('    0x%x %-12s %s'%(a,i.mnemonic,i.op_str))

# ---------- E. F7 0x7cca19 thunk ----------
s7=cfg(0x7cca19); n7,b7=span(s7)
print('F7 0x7cca19 insns=%d bytes=%d rets=%s'%(n7,b7,['0x%x'%r for r in rets(s7)]))
for a in sorted(s7): print('    0x%x %-12s %s'%(a,s7[a].mnemonic,s7[a].op_str))

# ---------- F. F1/F2/F3 立即数结构 ----------
def body(f,tag):
    s=cfg(f); n,b=span(s)
    print('%s 0x%x insns=%d bytes=%d rets=%s'%(tag,f,n,b,['0x%x'%r for r in rets(s)]))
    imms=collections.Counter(); calls=collections.OrderedDict(); gl=collections.Counter()
    for a in sorted(s):
        i=s[a]
        for op in i.operands:
            if op.type==2: imms[op.imm]+=1
        if i.mnemonic=='call':
            o=i.operands[0]
            if o.type==2: calls.setdefault(o.imm,0); calls[o.imm]+=1
        for op in i.operands:
            if op.type==1 and op.mem.base==0 and op.mem.index==0 and op.mem.disp:
                gl[op.mem.disp]+=1
    print('   imms:', ' '.join('0x%x:%d'%(k,v) for k,v in sorted(imms.items()) if k>0x30))
    print('   calls:', ' '.join('0x%x:%d'%(k,v) for k,v in sorted(calls.items())))
    print('   globals:', ' '.join('0x%x:%d'%(k,v) for k,v in sorted(gl.items())))
    return s
b1=body(0x7cc6c3,'F1'); b2=body(0x7cc752,'F2'); b3=body(0x7cc7e7,'F3')

json.dump({'P':P,'F':F},open('/home/t628/projects/ra2-campaign-forge/_r217/v1.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
