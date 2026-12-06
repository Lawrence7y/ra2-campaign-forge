# -*- coding: utf-8 -*-
"""R215 v3：从 0x7d68fb / 0x7d6146 抽取 GetLocaleInfo 字段表（type code -> 目标偏移 / arg1）
并抽取 0x7d6830 / 0x7d6624 / 0x7d60b5 的字段布局与释放序列。"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
def one(a):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+16],a): return i
    return None
def cfg(entry,maxins=6000,maxvisit=8000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if len(seen)>=maxvisit: raise RuntimeError('visit overflow')
            if a in seen or not(lo<=a<hi): break
            i=one(a)
            if i is None: break
            seen[a]=i
            if len(seen)>maxins: raise RuntimeError('insn overflow')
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

def table(ent,label):
    G=cfg(ent); L=[(i.address,i.mnemonic,i.op_str) for i in G]
    sites=[k for k,(a,m,o) in enumerate(L) if m=='call' and o=='0x7daf28']
    out=[]
    for k in sites:
        win=L[max(0,k-6):k]
        typ=None;arg1=None;dst=None;lcid=None
        # 逆序扫描 push 序列：最后 push 的是 arg1? 按 cdecl 从右到左压栈 => 最后 push = arg1
        pushes=[(a,o) for a,m,o in win if m=='push']
        vals=[o for a,o in pushes]
        if len(vals)>=4:
            arg1=vals[-1]; lcid=vals[-2]; typ=vals[-3]; dst=vals[-4]
        out.append(dict(site='0x%x'%L[k][0],arg1=arg1,lcid=lcid,type=typ,dst=dst,
                        raw=['0x%x %s %s'%(a,m,o) for a,m,o in win]))
    print('==== %s 0x%x  n=%d bytes=%d  calls=%d'%(label,ent,len(G),sum(i.size for i in G),len(sites)))
    for r in out:
        print('  site=%s type=%s lcid=%s arg1=%s dst=%s'%(r['site'],r['type'],r['lcid'],r['arg1'],r['dst']))
    return dict(ent='0x%x'%ent,n=len(G),by=sum(i.size for i in G),calls=out)

o1=table(0x7d68fb,'MONETARY_LOAD')
o2=table(0x7d6146,'TIME_LOAD')
json.dump({'monetary':o1,'time':o2},open('/home/t628/projects/ra2-campaign-forge/_r215/v3_tables.json','w'),indent=1)

print('\n==== 静态/全局槽 dword ====')
for va in (0x87d620,0x87d5e8,0x87d5f0,0x87d5f4,0x87d5f8,0x87c1e0,0x87c1e8,0x87c7a0,0x87c7a4,
           0xb782a0,0xb782a4,0xb782a8,0xb782ac,0xb782b0,0xb78504,0xb78508,0xb7850c,0xb78510,
           0xb78514,0xb78518,0xb7851c,0xb7853a,0xb7853e,0xb78540,0xb78534,0xb78594):
    o=X.r2o(va)
    print('  [0x%08x] = 0x%08x   fileoff=%d'%(va,struct.unpack_from('<I',R,o)[0],o))
print('\n==== 静态串/缓冲区 ====')
for va in (0x87d5e8,0x87c1e8,0x826598):
    print('  cstr 0x%08x = %r'%(va,X.cstr_at(va,40)))
