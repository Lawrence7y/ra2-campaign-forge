# -*- coding: utf-8 -*-
"""R279 correction: ctor 0x5b3c20 sites inside 0x530460 are 22, not 24.
Applies a byte-exact replacement to the four documents with wx backup, CR assertion,
single write and readback verification. Also records the defect in each doc."""
import hashlib,os,re,time
ROOT='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
TS=time.strftime('%Y%m%d_%H%M%S')
F={'R14':ROOT+'/R14_COMMON.md','LED':'/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
   'LOCK':'/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK','BRD':ROOT+'/STATUS_BOARD.md'}
CR={'R14':1081,'LED':337,'LOCK':137,'BRD':0}
REPL=[('站点 24 个','站点 22 个'),
      ('24 个 ctor 站点','22 个 ctor 站点'),
      ('ctor 0x5b3c20 站点 24 个','ctor 0x5b3c20 站点 22 个')]
NOTE_R14 = "\n**M · 自抓缺陷 5（本轮内订正）.** MIX 段落的 ctor 0x5b3c20 站点首版写成 24 个，实测 [0x530460,0x5312a0) 内恰 **22 个**（0x5304ca/529/569/5a9/5e5/64b/6d4/75d/81c/871/95b/9b0/aa2/b3a/bd4/c6b/cd5/f76/fcb/10a1/10f6/1257），全镜像 call 0x5b3c20 共 **60** 处、体外 38 处。成因：把窗口外相邻函数 0x530055/0x530111 两处计入（它们属 0x530000 与 0x5301a0 段）。已按实测改写 R14/LED/LOCK/看板四处表述。\n"
NOTE_OTHER = "\n- 自抓缺陷 5（本轮内订正）：ctor 0x5b3c20 站点首版写 24 个，实测窗口内恰 22 个（全镜像 60 处、体外 38 处），成因是把 0x530055 / 0x530111 两处窗口外站点计入；四处文档已按实测改写。\n"
for k,p in F.items():
    b=open(p,'rb').read(); cr0=b.count(b'\r'); assert cr0==CR[k],(k,cr0)
    bak=os.path.join(BASE,'%s.before_R279_fix24_%s.bak'%(k,TS))
    with open(bak,'xb') as f: f.write(b)
    s=b.decode('utf-8')
    n=0
    for a,c in REPL:
        c2=s.count(a)
        if c2: s=s.replace(a,c); n+=c2
    # only append the defect note if the doc does not already carry it
    marker='自抓缺陷 5'
    if marker not in s:
        s = s + (NOTE_R14 if k=='R14' else NOTE_OTHER)
    nb=s.encode('utf-8')
    assert nb.count(b'\r')==CR[k],(k,'CR after')
    assert nb!=b
    h=hashlib.sha256(nb).hexdigest()
    with open(p,'wb') as f: f.write(nb)
    back=open(p,'rb').read()
    assert back==nb and hashlib.sha256(back).hexdigest()==h
    assert back.count(b'\r')==CR[k]
    print(f'FIX {k}: replacements={n} bytes {len(b)}->{len(nb)} CR={back.count(b"\r")} lines={back.count(chr(10).encode())}')
print('board lines now', open(F['BRD'],'rb').read().count(b'\n'))
open('/home/t628/projects/ra2-campaign-forge/_r279_lead/w4_fix24.txt','w').write('ok\n')
