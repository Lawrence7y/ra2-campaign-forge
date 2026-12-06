#!/usr/bin/env python3
"""R480 C16 显式重钉：ast 取旧表/旧 pin，旧 norm sha 必须命中旧 pin；新增 768 floor 并重钉 sha。"""
from pathlib import Path
import ast, hashlib, re, sys

ROOT=Path('/home/t628/projects/ra2-campaign-forge')
P=ROOT/'lead/next_re_20261117_r14/check_disc.py'
R14=ROOT/'lead/next_re_20261117_r14/R14_COMMON.md'
BAK=ROOT/'R17_LEAD_BASELINE/r480_c16_check_disc.py.bak'

def norm_sha(d): return hashlib.sha256('\n'.join('%d:%d'%(k,d[k]) for k in sorted(d)).encode()).hexdigest()

src=P.read_text()
tree=ast.parse(src)
floors=pin=None
for n in tree.body:
    if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):
        if n.targets[0].id=='C16_FLOORS': floors=ast.literal_eval(n.value)
        if n.targets[0].id=='C16_FLOORS_SHA256': pin=ast.literal_eval(n.value)
assert floors is not None and pin is not None
assert norm_sha(floors)==pin, ('old pin mismatch',norm_sha(floors),pin)

# 按 check_disc.py C16b 算法实测 2.768 节字节长度
lines=R14.read_text(errors='replace').split('\n')
cur=None; buf=[]; secs={}
for l in lines:
    m=re.match(r'^##\s+2\.(\d+)\b',l)
    if m:
        if cur is not None: secs[cur]=len('\n'.join(buf).encode())
        cur=int(m.group(1)); buf=[l]
    elif cur is not None: buf.append(l)
if cur is not None: secs[cur]=len('\n'.join(buf).encode())
floor768=secs.get(768)
assert floor768 is not None and floor768>0, ('2.768 section missing',floor768)
assert 768 not in floors

new=dict(floors); new[768]=floor768
newsha=norm_sha(new)
assert newsha!=pin
old_src=src
# 在 } 前插入新 floor 行（C16_FLOORS 表末）
pat="    767: 970,\n"
assert old_src.count(pat)==1
src2=old_src.replace(pat,"    767: 970,\n    768: %d,\n"%floor768,1)
pat2="C16_FLOORS_SHA256 = '%s'"%pin
assert src2.count(pat2)==1
src2=src2.replace(pat2,"C16_FLOORS_SHA256 = '%s'"%newsha,1)
# 确认除两处外无改写
a=old_src.split('\n'); b=src2.split('\n')
assert len(b)==len(a)+1, (len(a),len(b))
diff=[i for i,(x,y) in enumerate(zip(a,b[:diff_i])) ] if False else None
# 逐行差异：插入一行 + 改写 pin 行
import difflib
ops=[o for o in difflib.ndiff(a,b) if o[0] in '+-']
ins=[o for o in ops if o.startswith('+ ') and '768:' in o]
assert len(ins)==1, ops
pin_changed=[o for o in ops if o.startswith('- C16_FLOORS_SHA256')]
assert len(pin_changed)==1, ops
assert len(ops)==3, ops  # 1 插入 + 1 删旧 pin + 1 新 pin
with BAK.open('xb') as f: f.write(old_src.encode())
with P.open('wb') as f: f.write(src2.encode())
got=P.read_text()
tree2=ast.parse(got); f2=p2=None
for n in tree2.body:
    if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name):
        if n.targets[0].id=='C16_FLOORS': f2=ast.literal_eval(n.value)
        if n.targets[0].id=='C16_FLOORS_SHA256': p2=ast.literal_eval(n.value)
assert f2==new and p2==newsha and norm_sha(f2)==p2
print('C16 repin OK: floor768=%d sha %s -> %s'%(floor768,pin[:16],newsha))
print('newsha',newsha)
