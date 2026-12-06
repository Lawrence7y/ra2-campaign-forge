# -*- coding: utf-8 -*-
"""R215 v5：索引式寻址补普查（0xb78298 分类槽数组，stride 4）+ 0x7cdd5a 写点核验
关键：v4 精确 token 普查只匹配 [0xNNN] 字面，漏掉 [reg*4+0xNNN] 形态。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
LIN=[]
for base in range(lo,hi,0x10000):
    end=min(base+0x10000,hi); o=X.r2o(base)
    for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base): LIN.append((a,mn,ops))
BASE=0xb78298
print('== 索引式引用 0xb78298（任意操作数形态）==')
for a,mn,o in LIN:
    if '0xb78298' in o:
        print('  %08x %-8s %s'%(a,mn,o))
print('\n== 索引式引用 0x87c480 分类表 ==')
for a,mn,o in LIN:
    if '0x87c480' in o or '0x87c484' in o:
        print('  %08x %-8s %s'%(a,mn,o))
print('\n== 0x7cdd5a 体内 (setlocale 主写点) — 反汇编 ==')
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('ovf')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('ovf2')
            m=i.mnemonic
            if m.startswith('ret') or m in ('int3','hlt'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==2 and lo<=t.imm<hi: work.append(t.imm)
                a=i.address+i.size; continue
            a=i.address+i.size
    return [seen[a] for a in sorted(seen)]
G=cfg(0x7cdd5a)
print('  0x7cdd5a n=%d bytes=%d'%(len(G),sum(i.size for i in G)))
for i in G:
    if 'b78298' in i.op_str or '0xb782' in i.op_str:
        print('   %08x %-8s %s'%(i.address,i.mnemonic,i.op_str))
print('\n== 0x7d3374 / 0x7c9430 语义（分配器候选）==')
for ent,nm in ((0x7d3374,'0x7d3374'),(0x7c9430,'0x7c9430')):
    g=cfg(ent)
    print('  %s n=%d bytes=%d'%(nm,len(g),sum(i.size for i in g)))
    for i in g: print('   %08x %-10s %s'%(i.address,i.mnemonic,i.op_str))
print('\n== 静态记录模板 ==')
for va in (0x87c1e8,0x7f9788,0x87d5e8,0xb78594):
    o=X.r2o(va)
    if o is None: print('  0x%x = BSS(无文件字节)'%va); continue
    print('  0x%x dword=0x%x cstr=%r'%(va,struct.unpack_from('<I',R,o)[0],X.cstr_at(va,40)))
