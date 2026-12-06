# -*- coding: utf-8 -*-
"""R215 v4：0xb78298 分类状态数组普查（stride 4，索引=LC_* 类别号）+ BSS 归属判定"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
D=X.B['.data']
print('== .data  layout: va=%s vsize=%s rawsize=%s  file_end=0x%x  virt_end=0x%x'%(
      D['va'],D['vsize'],D['rawsize'],D['hi_file'],D['hi_virt']))
def isbss(va):
    return D['hi_file']<=va<D['hi_virt']
def lin():
    for base in range(lo,hi,0x10000):
        end=min(base+0x10000,hi); o=X.r2o(base)
        for a,sz,mn,ops in X.md_l.disasm_lite(R[o:X.r2o(end)],base):
            yield a,sz,mn,ops
LIN=list(lin())
print('== 全 .text md_l 线性条目 = %d'%len(LIN))
def census(va):
    tok='[0x%x]'%va; rd=[];wr=[];lea=[]
    for a,sz,mn,ops in LIN:
        if tok in ops:
            if ',' in ops:
                dst=ops.split(',')[0].strip()
                wm=mn in ('mov','and','or','xor','add','sub')
                (wr if (wm and dst.endswith(tok)) else rd).append((a,mn,ops))
            else:
                (wr if mn in ('inc','dec','not','neg') else rd).append((a,mn,ops))
        elif mn=='lea' and tok in ops and '+' in ops:
            lea.append((a,mn,ops))
    return rd,wr,lea
print('\n== 类别状态数组普查 (数组基址 0xb78298, stride 4) ==')
rows=[]
for k in range(0,9):
    va=0xb78298+4*k
    rd,wr,lea=census(va)
    rows.append(dict(off=k*4,va='0x%x'%va,bss=isbss(va),R=len(rd),W=len(wr),
                     wpts=['0x%x'%a for a,_,_ in wr],
                     lea=['0x%x %s'%(a,o) for a,_,o in lea]))
    print('  +0x%02x [0x%08x] bss=%s R=%2d W=%2d  write=%s'%(k*4,va,isbss(va),len(rd),len(wr),
          [hex(a) for a,_,_ in wr]))
print('\n== lea 形态引用（用于验证 base+idx*4 寻址）==')
for r in rows:
    if r['lea']: print('  +0x%02x 0x%x  lea=%s'%(r['off'],int(r['va'],16),r['lea'][:4]))
json.dump(rows,open('/home/t628/projects/ra2-campaign-forge/_r215/v4_cat_array.json','w'),indent=1)
