# -*- coding: utf-8 -*-
"""E6 订正（续）：R14 §2.241 / GOAL §1291 / LOCK QZJ 三处字节数预估 -> 实测值。"""
import os,hashlib
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
FILES=[
 ('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md',
  1081, u'L. 落盘与门禁.** R14_COMMON **§2.241** CR 保持 **1081**', 'r14b'),
 ('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',
  337, u'**十、落盘与门禁.** R14_COMMON §2.241 CR 保持 1081', 'goalb'),
 ('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', 137,
  u'**QZJ10. ⚪ 收口与门禁.** R14_COMMON **§2.241** CR 保持 **1081**', 'lockb'),
]
for p,cr,anchor,tag in FILES:
    b=open(p,'rb').read(); assert b.count(b'\r')==cr, (p,b.count(b'\r'))
    s=b.decode('utf-8')
    assert anchor in s, (p,'anchor missing')
    dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    print('BAK %s'%os.path.basename(dst))
# 逐条替换预估值为实测（实测见末尾打印）
REPL=[
 ('R14_COMMON.md',[(u'ARCH CR 保持 **2952**（1604877→1609082 B），归档后 **228 行**，追加后 **240 行** ≤ 300',
                    u'ARCH CR 保持 **2952**（1604877→1609082 B），归档后 **228 行**，追加后 **245 行** ≤ 300')]),
 ('GOAL_THREE_TARGETS_20261018.md',[(u'ARCH CR 保持 2952，1604877→1609082 B，归档后 228 行，追加后 240 行 ≤300',
                    u'ARCH CR 保持 2952，1604877→1609082 B，归档后 228 行，追加后 245 行 ≤300')]),
 ('LEAD_LOCK',[(u'归档后 **228 行**，追加后 **240 行** ≤ 300',
                u'归档后 **228 行**，追加后 **245 行** ≤ 300')]),
]
for p,cr,anchor,tag in FILES:
    s=open(p,'rb').read().decode('utf-8')
    for fn,pairs in REPL:
        if not p.endswith(fn): continue
        for o,n in pairs:
            if o in s:
                s=s.replace(o,n); print('REPL in %s'%fn)
    open(p,'wb').write(s.encode('utf-8'))
    b=open(p,'rb').read(); assert b.count(b'\r')==cr
    print('OK %-42s %d B CR=%d'%(os.path.basename(p),len(b),b.count(b'\r')))
