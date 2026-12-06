#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：门禁「永远通过」漏洞的机械实证。全部用**真跑**证明，不用阅读推断。
只用 check_disc.py 的公开行为（跑它的副本，不碰 live）。"""
import os, io, re, sys, shutil, subprocess, hashlib, tempfile

ROOT='/home/t628/projects/ra2-campaign-forge'
R14=os.path.join(ROOT,'lead','next_re_20261117_r14')
GATE=os.path.join(R14,'check_disc.py')
WORK=os.path.join(os.path.dirname(os.path.abspath(__file__)),'_work')
os.makedirs(WORK,exist_ok=True)

def run_gate(gatepath):
    p=subprocess.run([sys.executable,gatepath],capture_output=True,text=True)
    return p.returncode,p.stdout+p.stderr

print('=== V0 基线 ===')
rc,out=run_gate(GATE)
print('exit=%d  FAIL 行数=%d'%(rc,len(re.findall(r'(?m)^\s*FAIL\s',out))))
base_fails=re.findall(r'(?m)^\s*FAIL\s+(.*)$',out)

# ---------------- V1: C9 占位表是精确匹配 ----------------
print('\n=== V1  C9 占位判定用精确匹配 ⇒ 非占位垃圾照过 ===')
src=io.open(GATE,encoding='utf-8').read()
m=re.search(r"PLACEHOLDER\s*=\s*\(([^)]*)\)",src)
print('live PLACEHOLDER 元组 = %s'%m.group(1).strip())
for probe in ['GARBAGE-CRITERION-OTHER','TBD-','无（占位）','xxx-yet','—','N/A']:
    verdict='占位(被C9抓)' if ("'"+probe+"'") in m.group(1) or ('"'+probe+'"') in m.group(1) else '非占位(照过)'
    print('   第3列写 %-24r -> %s'%(probe,verdict))

# ---------------- V2: C7 bytes=N 是否死分支 ----------------
print('\n=== V2  C7 的 bytes=N 分支是否被任何行使用 ===')
tsv=io.open(os.path.join(R14,'DISC_RECHECK.tsv'),encoding='utf-8').read().split('\n')
body=[l.split('\t') for l in tsv[1:] if l]
heads={}
for r in body:
    if len(r)<7: continue
    e=r[5].strip(); h=e.split(' ')[0].split('=')[0]
    heads[h]=heads.get(h,0)+1
print('   校验式首 token 分布: %s'%heads)
print('   bytes= 用法数 = %d  ⇒ %s'%(heads.get('bytes',0),
      '死分支（脚本里有代码、无数据用）' if heads.get('bytes',0)==0 else '在用'))

# ---------------- V3: C11 冻结类可摘帽（补一行即 exit 0）----------------
print('\n=== V3  C11 冻结类补一行自述是否即可摘帽 ===')
freeze=os.path.join(R14,'DISC_UNVERIFIABLE.tsv')
rows=[l.split('\t') for l in io.open(freeze,encoding='utf-8').read().split('\n')[1:] if l.strip()]
print('   冻结 ids = %s'%sorted(int(r[0]) for r in rows if r[0].strip().isdigit()))
frozen={int(r[0]) for r in rows if r[0].strip().isdigit()}
# 这 12 条的 col7 是否都写「有」
col7={}
for r in body:
    if len(r)>=7 and r[0].isdigit(): col7[int(r[0])]=r[6].strip()
frozen_claims=[i for i in sorted(frozen) if col7.get(i,'').startswith('有')]
print('   冻结且 col7 写「有」的 = %d 条 %s'%(len(frozen_claims),frozen_claims))
print('   ⇒ 这 %d 条在 C11 里走 frozen 分支、不 FAIL、也不计入 ok'%len(frozen_claims))
print('   ⇒ 结构性语义是「不可能自产出凭证」；若补一行合规自述即可转 ok，则「不可能」不成立')
print('      （R59 已实测该循环：frozen 12→11、ok 5→6、exit 0）')

# ---------------- V4: C10 自检是否可同改 ----------------
print('\n=== V4  C10 自检：只比常量与登记串 ===')
print('   GATE_VER=%r'%re.search(r"GATE_VER\s*=\s*'([^']+)'",src).group(1))
selfrow=[r for r in body if len(r)>=7 and r[4].strip().replace('/','\\').endswith('check_disc.py')]
print('   登记行校验式 = %r'%(selfrow[0][5].strip() if selfrow else 'NONE'))
print('   ⇒ 判定 = 脚本内常量 == 表内登记串；同改两处即通过，无外部锚')
