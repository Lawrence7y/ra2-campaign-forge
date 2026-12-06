#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R87：C11 冻结摘帽漏洞的**真跑实证**（v2，修掉 v1 的两处路径拼接 bug）。

做法：把 live 树复制到 _work/live（只复制门禁需要的子树），跑副本门禁作正控 P0。
再在第二份副本里给一条冻结纪律的产物追加一条合规自述行，跑门禁看 C11 计数。
反控 P2：追加一行**不合规**自述（conclusion 越界）⇒ 必须不摘帽。
反控 P3：对一条**非冻结**纪律（本来 FAIL 的 3）补合规行 ⇒ 必须由 fail 转 ok（证明补行机制本身有效）。
live 一个字节都不动（收尾 sha256 校验）。"""
import os, io, re, sys, shutil, subprocess, hashlib

ROOT='/home/t628/projects/ra2-campaign-forge'
HERE=os.path.dirname(os.path.abspath(__file__))
WORK=os.path.join(HERE,'_work')
SRC_R14=os.path.join(ROOT,'lead','next_re_20261117_r14')

def build(dst):
    """把 live 树里门禁需要的部分复制到 dst；返回 dst 下的 R14 目录。"""
    if os.path.exists(dst): shutil.rmtree(dst)
    dst_r14=os.path.join(dst,'lead','next_re_20261117_r14')
    os.makedirs(os.path.dirname(dst_r14),exist_ok=True)
    for n in os.listdir(SRC_R14):
        s=os.path.join(SRC_R14,n)
        if os.path.isdir(s):
            if n in ('R17_LEAD_BASELINE','_cards','__pycache__'): continue
            shutil.copytree(s,os.path.join(dst_r14,n))
        else:
            shutil.copy2(s,os.path.join(dst_r14,n))
    led=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
    shutil.copy2(led,os.path.join(dst,'lead','GOAL_THREE_TARGETS_20261018.md'))
    return dst_r14

def gate(r14dir):
    p=os.path.join(r14dir,'check_disc.py')
    r=subprocess.run([sys.executable,p],capture_output=True,text=True)
    out=r.stdout+r.stderr
    m=re.search(r'C11 col7 machine-check: ok=(\d+) fail=(\d+) frozen-unverifiable=(\d+) claims-none=(\d+)',out)
    return r.returncode, (tuple(int(x) for x in m.groups()) if m else None), out

def live_sha():
    h=hashlib.sha256()
    for n in sorted(os.listdir(SRC_R14)):
        p=os.path.join(SRC_R14,n)
        if os.path.isfile(p): h.update(n.encode()); h.update(open(p,'rb').read())
    return h.hexdigest()

sha_before=live_sha()

print('=== P0 正控：副本不改造 ===')
R14C=build(os.path.join(WORK,'live'))
rc0,c0,out0=gate(R14C)
print('  副本 exit=%d C11(ok,fail,frozen,none)=%s FAIL行=%d'%(rc0,c0,len(re.findall(r'(?m)^\s*FAIL\s',out0))))
rcL,cL,outL=gate(SRC_R14)
print('  live exit=%d C11=%s'%(rcL,cL))
print('  副本 == live :', (rc0,c0)==(rcL,cL))

TSV=os.path.join(SRC_R14,'DISC_RECHECK.tsv')
body=[l.split('\t') for l in io.open(TSV,encoding='utf-8').read().split('\n')[1:] if l.strip()]
FRZ=os.path.join(SRC_R14,'DISC_UNVERIFIABLE.tsv')
frozen={int(l.split('\t')[0]) for l in io.open(FRZ,encoding='utf-8').read().split('\n')[1:]
        if l.strip() and l.split('\t')[0].strip().isdigit()}

def add_line(rootdir, disc, conclusion):
    row=[r for r in body if int(r[0])==disc][0]
    prod=os.path.join(rootdir, row[4].strip().replace('\\',os.sep).replace('/',os.sep))
    assert os.path.isfile(prod), 'product missing: %s'%prod
    line='DISC_RECHECK discipline=%d round=R86 at=2026-11-22T20:00:00+08:00 anchors=sha256:%s conclusion=%s\n'%(
        disc, hashlib.sha256(row[3].encode()).hexdigest(), conclusion)
    b=os.path.getsize(prod)
    with io.open(prod,'a',encoding='utf-8',newline='\n') as f: f.write(line)
    return prod, b, os.path.getsize(prod)

def trial(name, disc, conclusion, expect):
    d=os.path.join(WORK,name)
    r14=build(d)
    prod,b0,b1=add_line(d,disc,conclusion)
    rc,c,out=gate(r14)
    print('\n=== %s：纪律 %d（%s）追加一行 conclusion=%s ==='%(name,disc,
          '冻结类' if disc in frozen else '非冻结',conclusion))
    print('  %s  %d B -> %d B'%(os.path.basename(prod),b0,b1))
    print('  exit=%d C11(ok,fail,frozen,none)=%s'%(rc,c))
    if c and c0:
        print('  Δok=%+d Δfail=%+d Δfrozen=%+d'%(c[0]-c0[0],c[1]-c0[1],c[2]-c0[2]))
    ok = (c==expect)
    print('  期望 %s ⇒ %s'%(expect,'符合' if ok else '**不符合**'))
    return ok,c

print('\n' + '='*70)
r1=trial('decap', 1, 'UNKNOWN', (c0[0]+1, c0[1], c0[2]-1, c0[3]))
r2=trial('badline', 1, 'MAYBE', (c0[0], c0[1], c0[2], c0[3]))
print('\n  badline 的 FAIL 明细（应出现 discipline 1 的新 FAIL）:')
d2=os.path.join(WORK,'badline','lead','next_re_20261117_r14')
rc,c,out=gate(d2)
for l in re.findall(r'(?m)^\s*FAIL\s+(.*)$',out):
    if 'id 1 ' in l: print('    '+l[:120])

r3=trial('live_ok', 3, 'PASS', (c0[0]+1, c0[1]-1, c0[2], c0[3]))

sha_after=live_sha()
print('\n=== live 未被改动 ===')
print('  前 %s'%sha_before[:24]); print('  后 %s'%sha_after[:24])
print('  相同:', sha_before==sha_after)
