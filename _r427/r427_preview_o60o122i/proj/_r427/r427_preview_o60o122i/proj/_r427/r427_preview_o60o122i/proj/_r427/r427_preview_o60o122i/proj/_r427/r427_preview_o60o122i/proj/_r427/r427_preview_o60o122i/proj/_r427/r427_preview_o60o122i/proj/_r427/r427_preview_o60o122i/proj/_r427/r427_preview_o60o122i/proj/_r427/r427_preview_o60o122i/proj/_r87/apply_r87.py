#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：把 T1/T2 两处加严落到 live 门禁。纪律：先备份、断言旧状态、写、回读、跑门禁。"""
import os, io, re, sys, shutil, subprocess, hashlib, datetime

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(R14,'R17_LEAD_BASELINE')
GATE=os.path.join(R14,'check_disc.py')
HERE=os.path.dirname(os.path.abspath(__file__))

fails=0
def ck(n,c,d=''):
    global fails
    print(('  PASS ' if c else '  FAIL ')+n+(('  | '+str(d)) if d else ''))
    if not c: fails+=1

NL = '\r\n'   # live check_disc.py 是 CRLF（实测 CRLF=309 / LF=311）
C9OLD=NL.join([
 '    if r[2].strip() in PLACEHOLDER:',
 "        fails.append('C9 id %s judge-column empty/placeholder' % r[0])",
 '    if r[3].strip() in PLACEHOLDER:',
 "        fails.append('C9 id %s anchor-column empty/placeholder' % r[0])"])
C9NEW=NL.join([
 '    _jp, _jr = _PLACE_IS(r[2].strip())',
 '    _ap_, _ar = _PLACE_IS(r[3].strip())',
 '    if _jp:',
 "        fails.append('C9 id %s judge-column empty/placeholder (%s)' % (r[0], _jr))",
 '    if _ap_:',
 "        fails.append('C9 id %s anchor-column empty/placeholder (%s)' % (r[0], _ar))"])
T2OLD=NL.join([
 '    if ok:',
 '        c11_ok += 1',
 '    elif n in C11_FROZEN:'])
T2NEW=NL.join([
 '    if ok:',
 '        # R87-T2: frozen-class self-produced evidence must FAIL',
 '        # R87-T2：冻结档语义是「结构上不可能自产出凭证」。
        # 一旦该档产物出现通过校验的自述行，即违规，必须 FAIL。
        # 旧实现把它计入 ok，等于把违规记成好事（R87 实测摘帽漏洞）。
        if n in C11_FROZEN:',
 '        if n in C11_FROZEN:',
 '            c11_fail += 1',
 "            fails.append('C11 id %s registered structurally-unverifiable but now carries "
 "a PASSING self-description line (R87-T2)' % r[0])",
 '            continue',
 '        c11_ok += 1',
 '    elif n in C11_FROZEN:'])

raw=open(GATE,'rb').read()
sha_old=hashlib.sha256(raw).hexdigest()
cr_old=raw.count(b'\r\n'); lf_old=raw.count(b'\n')
ts=datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
bak=os.path.join(BASE,'R87.before_check_disc_%s.bak'%ts)
with open(bak,'xb') as f: f.write(raw)
ck('check_disc.py 备份 wx 创建', open(bak,'rb').read()==raw)
print('  旧 sha256=%s  CR=%d  LF=%d  bytes=%d'%(sha_old[:16],cr_old,lf_old,len(raw)))

src=io.open(GATE,encoding='utf-8',newline='').read()
ck('T1 锚点存在', C9OLD in src)
ck('T2 锚点存在', T2OLD in src)
ck('尚未打过 T1', 'import place_r87 as _P87' not in src)
ck('尚未打过 T2', 'R87-T2：冻结档语义' not in src)

new=src.replace("PLACEHOLDER = ('',",
    "import place_r87 as _P87\n_PLACE_IS = _P87.is_placeholder\nPLACEHOLDER = ('',",1)
new=new.replace(C9OLD,C9NEW,1).replace(T2OLD,T2NEW,1)
new=new.replace("GATE_VER = 'R58'","GATE_VER = 'R87'",1)
io.open(GATE,'w',encoding='utf-8',newline='').write(new)

back=open(GATE,'rb').read()
ck('回读 CR 未新增（脚本本身行尾未变）', back.count(b'\r\n')==cr_old, back.count(b'\r\n'))
ck('T1 已就位', 'import place_r87 as _P87' in io.open(GATE,encoding='utf-8',newline='').read())
ck('T2 已就位', 'R87-T2：冻结档语义' in io.open(GATE,encoding='utf-8',newline='').read())
print('  新 bytes=%d (+%d)'%(len(back),len(back)-len(raw)))

# GATE_VER 变了 -> C10 登记行必须同步，否则门禁会红
tsv=os.path.join(R14,'DISC_RECHECK.tsv')
t=io.open(tsv,encoding='utf-8',newline='').read()
lines=t.split('\n')
hits=[i for i,l in enumerate(lines) if l.split('\t')[4:5]==['lead\\\\next_re_20261117_r14\\\\check_disc.py']]
print('  C10 自检登记行索引 =',hits)
if hits:
    i=hits[0]
    c=lines[i].split('\t')
    c[5]=c[5].replace("'R58'","'R87'")
    lines[i]='\t'.join(c)
    io.open(tsv,'w',encoding='utf-8',newline='').write('\n'.join(lines))
    print('  已同步 C10 登记串 -> %r'%c[5])

r=subprocess.run([sys.executable,GATE],capture_output=True,text=True)
o=r.stdout+r.stderr
print('\n=== 落地后门禁 ===')
print('  exit=%d'%r.returncode)
for l in o.splitlines():
    if l.startswith('C7') or l.startswith('C8') or l.startswith('C10') or 'machine-check' in l or l.strip().startswith('FAIL') or l.startswith('[exit'):
        print('   '+l[:150])
ck('T1/T2 落地后 FAIL 仍为 5（零误伤）', len(re.findall(r'(?m)^\s*FAIL\s',o))==5,
   len(re.findall(r'(?m)^\s*FAIL\s',o)))
ck('门禁仍 RED（诚实：5 FAIL 未修）', r.returncode==1)
print('\nFAIL=%d'%fails)
sys.exit(1 if fails else 0)
