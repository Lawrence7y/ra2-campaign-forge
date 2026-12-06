#!/usr/bin/env python3
"""R449 main-session rule-D recomputation of card B (C11 id triage + C16)."""
import os, re, sys, hashlib, ast, subprocess
ROOT = '/home/t628/projects/ra2-campaign-forge'
B = os.path.join(ROOT, '_r449/S449-R449-B/result.txt')
CHK = os.path.join(ROOT, 'lead/next_re_20261117_r14/check_disc.py')
b = open(B,'rb').read(); s = b.decode('utf-8','replace')
cs = open(CHK,'r',encoding='utf-8',errors='replace').read()
checks=[]
def ck(n,g,w): checks.append((n,g==w,g,w))
ck('B_lines', len(s.splitlines()), 312)
ck('B_sha', hashlib.sha256(b).hexdigest(), 'a2c3132305b6cfcab33ed9eca747353ed1a82a27b88b383176e61511dcfa353f')
t=ast.parse(cs); C11=None;C11B=None
for node in ast.walk(t):
    if isinstance(node,ast.Assign) and len(node.targets)==1 and isinstance(node.targets[0],ast.Name):
        nm=node.targets[0].id
        if nm=='C11_LANDABLE' and isinstance(node.value,ast.Set): C11=sorted(e.value for e in node.value.elts)
        if nm=='C11B_PIN_GAP' and isinstance(node.value,ast.List): C11B=[e.value for e in node.value.elts]
want=[3,4,11,12,13,14,15,17,22,26,27,28]
ck('ast_C11',C11,want); ck('ast_C11B',C11B,want)
m=re.search(r'C16_FLOORS\s*=\s*\{(.*?)\}',cs,re.S)
fl={int(k):int(v) for k,v in re.findall(r'(\d+)\s*:\s*(\d+)',m.group(1))}
ck('floor736',fl.get(736),1426)
sm=re.search(r"C16_FLOORS_SHA256\s*=\s*'([0-9a-f]+)'",cs)
ck('sha_const',sm.group(1),'775fc4c6459ab593ee9a52206f48d00e4eead6b8a4eb11c2cfe6b78a0fb995e1')
norm='\n'.join(f'{k}:{v}' for k,v in sorted(fl.items()))
ck('sha_recomputed',hashlib.sha256(norm.encode()).hexdigest(),sm.group(1))
ck('B_12_ids_h1',len(re.findall(r'^\s+id \d+\s+:\s+H1$',s,re.M)),12)
ck('B_detail_h1',len(re.findall(r'判定\s*:\s*H1',s)),14)  # 12 ids + C16 + overall
ck('B_verdict','总体判定: H1' in s,True)
ck('B_fake9999',all(x in s for x in ['9999 in C11_LANDABLE(set)  : False','9999 in C11B_PIN_GAP(list) : False','9999 in C16_FLOORS         : False']),True)
ck('B_five_class',all(f'id {i}' in s for i in [3,4,22,27,28]),True)
ck('B_seven_class',all(f'id {i}' in s for i in [11,12,13,14,15,17,26]),True)
r=subprocess.run(['python3',CHK],cwd=os.path.dirname(CHK),capture_output=True,text=True,timeout=180)
ck('gate_rc',r.returncode,0)
ck('gate_real_fail',len(re.findall(r'^\s*FAIL\b',r.stdout+r.stderr,re.M)),0)
ck('gate_C11b_gap12','gap(claims-none, can never FAIL)=12' in (r.stdout+r.stderr),True)
passed=sum(1 for _,ok,_,_ in checks if ok); failed=len(checks)-passed
out=['R449 main-session rule-D verification (card B + recompute)',f'checks_total={len(checks)} checks_pass={passed} checks_fail={failed}']
for n,ok,g,w in checks: out.append(f"  {'PASS' if ok else 'FAIL'} {n} got={g!r} want={w!r}")
open(os.path.join(ROOT,'_r449/verify_B.txt'),'w').write('\n'.join(out)+'\n')
print(out[0],out[1])
for n,ok,g,w in checks:
    if not ok: print('FAIL',n,'got',repr(g),'want',repr(w))
sys.exit(0 if failed==0 else 1)
