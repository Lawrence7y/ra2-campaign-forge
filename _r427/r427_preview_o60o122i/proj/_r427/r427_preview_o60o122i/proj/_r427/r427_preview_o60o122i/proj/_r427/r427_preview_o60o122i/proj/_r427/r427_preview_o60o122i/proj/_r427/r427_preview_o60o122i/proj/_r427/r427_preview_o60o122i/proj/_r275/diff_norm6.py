# -*- coding: utf-8 -*-
"""R275: 判定 466/954 是归一化口径 artefact：auditor 对 COL 名与 symbols key 各 strip 一次 @@，
而模板名以 @@@@ 结尾 => 双侧不对称。"""
import json,collections,sys,struct
sys.path.insert(0,'_r275')
exec(open('_r275/d_a12.py').read().split("print('\\n== A1 census")[0])
cols=scan_col(0x7f9594)
def norm1(s):  # auditor 口径：只去掉一层 @@
    n=s
    for p in ('.?AV','?AV','.?AU'):
        if n.startswith(p): n=n[len(p):]; break
    if n.endswith('@@'): n=n[:-2]
    return n
def normall(s):  # 正确口径：COL 名去一层 @@ 得 symbols key
    n=s
    for p in ('.?AV','?AV','.?AU'):
        if n.startswith(p): n=n[len(p):]; break
    if n.endswith('@@'): n=n[:-2]
    return n
d=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in d.items() if c.get('vtable_va')}
print('symbols key 以 @@@@ 结尾的数量:',sum(1 for k in S if k.endswith('@@@@')),'/',len(S))
famkey=collections.defaultdict(list)   # COL 名 -> 归一后的 key（与符号表同口径：去一层 @@）
for va,(td,nm,off) in cols.items(): famkey[norm1(nm)].append(va)
print('COL 归一后家族数:',len(famkey))
# auditor 用 norm1 再套到 symbols key 上（double-strip）
missA=[k for k in S if norm1(k) not in famkey]
print('auditor double-strip 造成的失配:',len(missA))
print('  其中以 @@@@ 结尾:',sum(1 for k in missA if k.endswith('@@@@')))
print('  单层键（不以 @@@@ 结尾）的失配:',sum(1 for k in missA if not k.endswith('@@@@')))
# 正确口径：symbols key 直接用（不 strip），家族键 = COL 名去一层
ok=bad=0; badl=[]
for k,c in S.items():
    col=int(c['col_va'],16); vs=famkey.get(k)
    if not vs: bad+=1; badl.append((k,'nofam')); continue
    if col==min(vs): ok+=1
    else: bad+=1; badl.append((k,hex(col),[hex(x) for x in sorted(vs)]))
print('正确口径：col_va == 家族最小地址 COL : %d / %d，违例 %d'%(ok,len(S),bad))
print('违例样例:',badl[:4])
