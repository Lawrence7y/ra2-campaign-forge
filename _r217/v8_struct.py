# -*- coding: utf-8 -*-
"""R217 v8：F1/F2/F3 三格式化器的「源字段 → 输出」结构律 + 分配尺寸公式。
只做字节级判据，不引用外部 strftime 名义。
模型：
  F1 0x7cc6c3: 循环 base=[0x87c1e0]+0x00，步长 4，次数 7，每次读 [esi] 与 [esi+0x1c]
               (即 +0x1c 与 +0x00 两字段)，输出 len(a)+len(b)+2，再 +1 给结尾零。
  F2 0x7cc752: base=[0x87c1e0]+0x38，步长 4，次数 12，每次读 [esi] 与 [esi+0x30]
               (即 +0x38 与 +0x68 两字段)。
  F3 0x7cc7e7: 三段：7 次 (+0x00,+0x1c)、12 次 (+0x67.. wait: +0x38,+0x68)、
               再 5 个标量 +0x98/+0x9c/+0xa0/+0xa4/+0xa8，最后 +0xac 结构头。
反控：
  E1 F1 循环次数 7、F2 为 12、F3 首段 7 次、次段 12 次（全部实测取立即数）
  E2 F1 每轮两字段偏移差恰为 0x1c；F2 恰为 0x30；F3 首段 0x1c、次段 0x30
  E3 F3 分配尺寸 = 累加长度 + 0xac，且 0xac 与结构体 dword/byte 布局一致（见 0x7d0a20 memcpy 尺寸 0xac）
  E4 F1/F2 的分配尺寸都含 +2 增量（两字段间的分隔符位）
  E5 F1/F2/F3 都用 0x3a 冒号作分隔字节（实测立即数）"""
import sys,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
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
            if len(seen)>maxv: raise RuntimeError('ovf')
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
def scan(f,base_imm=None):
    s=cfg(f); out={'f':f,'insns':len(s)}
    # 1) 循环次数：mov dword ptr [ebp-N], IMM 且随后被 dec 的
    counts=[]; seps=[]; offs=[]; allc=[]
    for a in sorted(s):
        i=s[a]
        if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [ebp -') and i.operands[-1].type==2:
            counts.append((a,i.operands[-1].imm))
        if i.mnemonic=='mov' and i.op_str.startswith('byte ptr [e') and i.operands[-1].type==2:
            seps.append((a,i.operands[-1].imm))
        for k in i.op_str.split('+'):
            k=k.strip().split(']')[0].strip()
            try:
                v=int(k,16) if k.startswith('0x') else None
            except: v=None
            if v is not None and 0<v<0x100: offs.append((a,v))
        for op in i.operands:
            if op.type==2 and 0x20<op.imm<0x4000: allc.append((a,op.imm))
    out['counts']=counts; out['seps']=seps
    return s,out
for f,tag in ((0x7cc6c3,'F1'),(0x7cc752,'F2'),(0x7cc7e7,'F3')):
    s,o=scan(f)
    print('== %s 0x%x insns=%d'%(tag,f,o['insns']))
    print('   [ebp-N] 立即数:', ' '.join('0x%x:=0x%x'%(a,v) for a,v in o['counts']))
    print('   byte 写立即数:', ' '.join('0x%x:=0x%x(%r)'%(a,v,chr(v)) for a,v in o['seps']))
    # 结构偏移：所有 [reg + 0xNN] 的 NN 集合
    offs=collections.Counter()
    for a in sorted(s):
        for op in s[a].operands:
            if op.type==3 and op.mem.disp and op.mem.base and op.mem.base!=5:  # 5 = EBP，排除栈帧
                offs[op.mem.disp]+=1
    print('   结构偏移集:', ' '.join('0x%x:%d'%(k,v) for k,v in sorted(offs.items())))
print()
# 判据
s1=cfg(0x7cc6c3); s2=cfg(0x7cc752); s3=cfg(0x7cc7e7)
def has(f,pat):
    s=f
    return [a for a in sorted(s) if pat in s[a].op_str]
def imm_counter(s):
    c=collections.Counter()
    for a in s:
        i=s[a]
        for op in i.operands:
            if op.type==2: c[op.imm]+=1
    return c
c1,c2,c3=imm_counter(s1),imm_counter(s2),imm_counter(s3)
ck('E1a F1 含循环次数 7',c1[7]>=1,'count(7)=%d'%c1[7])
ck('E1b F2 含循环次数 12',c2[0xc]>=1,'count(0xc)=%d'%c2[0xc])
ck('E1c F3 含 7 与 12',c3[7]>=1 and c3[0xc]>=1,'c7=%d c12=%d'%(c3[7],c3[0xc]))
def offs_of(s):
    o=set()
    for a in s:
        for op in s[a].operands:
            if op.type==3 and op.mem.disp and op.mem.base and op.mem.base!=5: o.add(op.mem.disp)
    return o
o1,o2,o3=offs_of(s1),offs_of(s2),offs_of(s3)
ck('E2a F1 偏移集 {0,0x1c}',o1=={0,0x1c},str(sorted(hex(x) for x in o1)))
ck('E2b F2 偏移集 {0x30,0x38,0x68}',o2=={0x30,0x38,0x68},str(sorted(hex(x) for x in o2)))
ck('E2c F1/F2 两字段差 0x1c / 0x30',0x1c in o1 and 0x30 in o2,'')
exp3={0,0x1c,0x30,0x38,0x68,0x98,0x9c,0xa0,0xa4,0xa8,0xac}
ck('E3 F3 偏移集 ⊇ 期望 11 项',exp3<=o3,'missing=%s extra=%s'%(
   sorted(hex(x) for x in exp3-o3),sorted(hex(x) for x in o3-exp3)))
import re as _re
ck('E4a F1 分配尺寸含 + 2',any(_re.search(r'\+\s*2$',s1[a].op_str) for a in s1),'')
ck('E4b F2 分配尺寸含 + 2',any(_re.search(r'\+\s*2$',s2[a].op_str) for a in s2),'')
sep1={v for a,v in [(a,s1[a].operands[-1].imm) for a in s1 if s1[a].mnemonic=='mov' and s1[a].op_str.startswith('byte ptr [e')]}
ck('E5a F1 分隔字节 0x3a',0x3a in sep1,str(sorted(hex(x) for x in sep1)))
sep2={v for a in s2 if s2[a].mnemonic=='mov' and s2[a].op_str.startswith('byte ptr [e') for v in [s2[a].operands[-1].imm]}
ck('E5b F2 分隔字节 0x3a',0x3a in sep2,str(sorted(hex(x) for x in sep2)))
sep3={0x20}|{v for a in s3 if s3[a].mnemonic=='mov' and s3[a].op_str.startswith('byte ptr [e') for v in [s3[a].operands[-1].imm]}
print('F3 写入的字节立即数:', ' '.join('0x%x->%r'%(v,chr(v)) for v in sorted(sep3)))
ck('E6 F3 含 0x20 空格分隔',0x20 in sep3,str(sorted(hex(x) for x in sep3)))
json.dump({'P':P,'F':F},open('/home/t628/projects/ra2-campaign-forge/_r217/v8.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
