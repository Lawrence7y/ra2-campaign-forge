# -*- coding: utf-8 -*-
"""R275: 复算审计员 d_a2rev 的 466/954 与主会话 954/954 的差异来源。"""
import json,re,sys,collections,struct
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=core(n)
byname=collections.defaultdict(list)
for c,n in COLS.items(): byname[n].append(c)
d=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in d.items() if c.get('vtable_va')}
inm=out=law=bad=0
miss=[]
for k,c in S.items():
    col=int(c['col_va'],16)
    lst=byname.get(k)
    if not lst:
        out+=1
        if len(miss)<6: miss.append(k)
        continue
    inm+=1
    # 该家族所有 COL（含未被 vtable 跟随的孤儿 COL）
    if col==min(lst): law+=1
    else: bad+=1
print('symbols 954 条：名字能在 COL 家族里找到 %d，找不到 %d'%(inm,out))
print('  找不到的样例:',miss)
print('  找到的 %d 条里 col_va == 家族最小地址 COL：%d，不成立 %d'%(inm,law,bad))
print()
print('找不到的原因（逐条看 name 与 COL 名对照）:')
for k in miss[:6]:
    c=S[k]; col=int(c['col_va'],16)
    print('   symbols key=%r  col_va=0x%06x 该地址的 COL 名=%r'%(k,col,COLS.get(col)))
print()
print('=== 若改用「该 col_va 自身所在的 COL 家族名」做键，则是否 954/954 ===')
ok=0; bad2=[]
for k,c in S.items():
    col=int(c['col_va'],16)
    if col not in COLS: bad2.append((k,'col_va not a COL')); continue
    fam=byname[COLS[col]]
    if col==min(fam): ok+=1
    else: bad2.append((k,hex(col),[hex(x) for x in fam]))
print('col_va 自身是 COL 且是该名家族的地址最小者：%d / %d，违例 %d'%(ok,len(S),len(bad2)))
print('违例样例:',bad2[:6])
