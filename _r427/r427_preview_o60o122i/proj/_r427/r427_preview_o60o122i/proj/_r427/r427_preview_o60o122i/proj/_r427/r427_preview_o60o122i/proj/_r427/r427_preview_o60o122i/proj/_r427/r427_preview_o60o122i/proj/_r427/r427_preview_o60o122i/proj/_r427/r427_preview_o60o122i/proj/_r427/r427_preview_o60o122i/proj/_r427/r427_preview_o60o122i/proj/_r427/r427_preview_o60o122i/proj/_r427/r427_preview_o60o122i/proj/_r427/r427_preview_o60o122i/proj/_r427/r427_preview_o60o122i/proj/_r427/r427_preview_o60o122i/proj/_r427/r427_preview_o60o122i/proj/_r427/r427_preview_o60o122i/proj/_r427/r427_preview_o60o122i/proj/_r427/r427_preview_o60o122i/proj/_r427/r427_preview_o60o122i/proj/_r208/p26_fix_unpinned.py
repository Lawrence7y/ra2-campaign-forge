# -*- coding: utf-8 -*-
"""E7 订正：未钉节数实测为 2（{240,241}，等于上限 2），非「0->1」。三件套 + 看板同步。"""
import os,hashlib
BASE='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
TGT=[
 ('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md',1081,'r14c',
  u'本轮新增节 `2.241` 属 C16 表外未钉节 ⇒ 未钉节数由 0 增至 **1**，仍 **≤ C16_UNPINNED_MAX=2**，故**无需重钉 `C16_FLOORS`**',
  u'本轮实测未钉节 = **{2.240, 2.241} 共 2 条**（`C16_FLOORS` 已钉 231 节 / R14 内 2.x 共 233 节），**恰等于 `C16_UNPINNED_MAX=2` 上限**，故**无需重钉 `C16_FLOORS`**；下一轮若再新增节即会越界，必须先重钉'),
 ('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',137,'lockc',
  u'本轮新增节 `2.241` 属 C16 表外未钉节 ⇒ 未钉节数由 0 增至 **1**，仍 **≤ C16_UNPINNED_MAX=2**，故**无需重钉 `C16_FLOORS`**',
  u'本轮实测未钉节 = **{2.240, 2.241} 共 2 条**（已钉 231 / R14 内 2.x 共 233），**恰等于 `C16_UNPINNED_MAX=2` 上限**，故**无需重钉 `C16_FLOORS`**；下一轮再新增节即越界，必须先重钉'),
 ('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md',0,'brd4',
  u'新节 `2.241` 为 C16 表外未钉节，未钉节数 0→**1** ≤ `C16_UNPINNED_MAX=2`，故未重钉 `C16_FLOORS`；三段实跑 exit 0',
  u'新节 `2.241` 为 C16 表外未钉节；**实测未钉节 = {2.240, 2.241} 共 2 条**（已钉 231 / R14 内 2.x 共 233），**恰等于 `C16_UNPINNED_MAX=2` 上限**，故未重钉 `C16_FLOORS`；三段实跑 exit 0（check_disc 31 项 / facts_floors D0–D10 / gate_runner G1=G2=G3=ok）'),
]
for p,cr,tag,old,new in TGT:
    b=open(p,'rb').read(); assert b.count(b'\r')==cr, (p,b.count(b'\r'))
    s=b.decode('utf-8'); assert s.count(old)==1, (p,'count',s.count(old))
    dst='%s/R208q_%s_%s_%s.bak'%(BASE,tag,os.path.basename(p),hashlib.sha256(b).hexdigest()[:12])
    fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
    try: os.write(fd,b)
    finally: os.close(fd)
    assert open(dst,'rb').read()==b
    s=s.replace(old,new)
    open(p,'wb').write(s.encode('utf-8'))
    a=open(p,'rb').read(); assert a.count(b'\r')==cr
    print('FIX %-34s %8d B CR=%d'%(os.path.basename(p),len(a),a.count(b'\r')))
