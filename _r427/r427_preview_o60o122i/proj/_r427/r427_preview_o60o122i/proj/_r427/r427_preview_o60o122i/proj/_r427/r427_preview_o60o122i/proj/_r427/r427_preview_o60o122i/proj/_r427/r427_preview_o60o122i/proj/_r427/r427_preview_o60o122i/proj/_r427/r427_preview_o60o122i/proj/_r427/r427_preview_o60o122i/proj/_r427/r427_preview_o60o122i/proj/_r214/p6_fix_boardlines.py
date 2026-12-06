# -*- coding: utf-8 -*-
"""R214 p6：订正四件套里「看板 270→234 行」的表述 —— 234 是归档后行数，追加第 214 轮后实测 247 行。
只做等长语义订正（LF 文本内替换，CR 不变量不变）。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
JOBS=[(TIER+'/R14_COMMON.md',1081),
      (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337),
      (ROOT+'/lead/LEAD_LOCK',137),
      (TIER+'/STATUS_BOARD.md',0)]
OLDS=['看板 270→**234 行**','看板 270→**234 行**）','270→**234 行**']
NEW_R14='看板 270→**234 行**（归档后）→**247 行**（追加第 214 轮后）'
NEW_GOAL='看板 270→234（归档后）→247（追加第 214 轮后）'
for p,cr in JOBS:
    b=open(p,'rb').read()
    assert b.count(b'\r')==cr,(p,b.count(b'\r'))
    t=b.decode('utf-8')
    n0=t.count('270→')
    t=t.replace('STATUS_BOARD 第 214 轮 **CR 保持 0**（开局 **270 行 ≥ 260 ⇒ 归档最早 2 段 36 行**，归档 **CR 保持 2952** / LF 10977→11014，看板 270→**234 行**）',
                'STATUS_BOARD 第 214 轮 **CR 保持 0**（开局 **270 行 ≥ 260 ⇒ 归档最早 2 段 36 行**，归档 **CR 保持 2952** / LF 10977→11014；看板 270→**234 行**（归档后）→**247 行**（追加本轮后））')
    t=t.replace('STATUS_BOARD 第 214 轮（CR 保持 **0**，开局 **270 行 >= 260 ⇒ 归档最早 2 段 36 行**，归档 CR 保持 **2952** / LF 10977→11014，看板 270→**234 行**）',
                'STATUS_BOARD 第 214 轮（CR 保持 **0**，开局 **270 行 >= 260 ⇒ 归档最早 2 段 36 行**，归档 CR 保持 **2952** / LF 10977→11014；看板 270→**234 行**（归档后）→**247 行**（追加本轮后））')
    t=t.replace('看板 270→**234 行**）','看板 270→**234 行**（归档后）→**247 行**（追加本轮后））')
    t=t.replace('看板 270→**234 行**。','看板 270→**234 行**（归档后）→**247 行**（追加本轮后）。')
    open(p,'wb').write(t.encode('utf-8'))
    r=open(p,'rb').read()
    assert r.count(b'\r')==cr,'CR drift'
    print('%-28s CR=%d 270→ occurrences before=%d after=%d sha=%s'%(os.path.basename(p),cr,n0,r.decode('utf-8').count('270→'),hashlib.sha256(r).hexdigest()[:12]))
