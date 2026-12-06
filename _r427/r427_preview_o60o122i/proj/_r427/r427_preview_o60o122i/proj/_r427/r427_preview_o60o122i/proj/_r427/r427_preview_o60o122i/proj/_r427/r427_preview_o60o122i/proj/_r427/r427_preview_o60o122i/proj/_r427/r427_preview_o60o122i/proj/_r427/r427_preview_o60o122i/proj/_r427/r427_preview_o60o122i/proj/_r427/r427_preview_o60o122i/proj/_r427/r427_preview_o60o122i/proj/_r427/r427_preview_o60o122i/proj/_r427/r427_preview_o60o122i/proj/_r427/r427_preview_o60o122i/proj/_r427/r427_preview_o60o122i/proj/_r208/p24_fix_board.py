# -*- coding: utf-8 -*-
"""E6 订正：看板第三段 D 条里的预估字节数与行数 -> 实测值（旧值先断言后替换，wx 备份）。"""
import os,hashlib
BRD='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md'
b=open(BRD,'rb').read(); assert b.count(b'\r')==0
dst='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE/R208q_brd3_%s.bak'%hashlib.sha256(b).hexdigest()[:12]
fd=os.open(dst,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644)
try: os.write(fd,b)
finally: os.close(fd)
assert open(dst,'rb').read()==b
s=b.decode('utf-8')
OLD=u'R14_COMMON §2.241 **CR 保持 1081**（2068828→2080844 B）；GOAL §1291 **CR 保持 337**（5551840→5559301 B）；LEAD_LOCK **QZI→QZJ CR 保持 137**（1606066→1618018 B）'
NEW=u'R14_COMMON §2.241 **CR 保持 1081**（2068828→2079487 B）；GOAL §1291 **CR 保持 337**（5551840→5558494 B）；LEAD_LOCK **QZI→QZJ CR 保持 137**（1606066→1617177 B）'
assert s.count(OLD)==1, s.count(OLD)
s=s.replace(OLD,NEW)
OLD2=u'归档后 **228 行**，追加后 **240 行** ≤ 300'
NEW2=u'归档后 **228 行**，追加后 **245 行** ≤ 300'
assert s.count(OLD2)==1
s=s.replace(OLD2,NEW2)
data=s.encode('utf-8')
open(BRD,'wb').write(data)
back=open(BRD,'rb').read()
assert back==data and back.count(b'\r')==0
print('BRD fixed: %d B, %d lines'%(len(back),back.count(b'\n')))
print('实测值写入：R14 2079487 / GOAL 5558494 / LOCK 1617177 / 245 行')
