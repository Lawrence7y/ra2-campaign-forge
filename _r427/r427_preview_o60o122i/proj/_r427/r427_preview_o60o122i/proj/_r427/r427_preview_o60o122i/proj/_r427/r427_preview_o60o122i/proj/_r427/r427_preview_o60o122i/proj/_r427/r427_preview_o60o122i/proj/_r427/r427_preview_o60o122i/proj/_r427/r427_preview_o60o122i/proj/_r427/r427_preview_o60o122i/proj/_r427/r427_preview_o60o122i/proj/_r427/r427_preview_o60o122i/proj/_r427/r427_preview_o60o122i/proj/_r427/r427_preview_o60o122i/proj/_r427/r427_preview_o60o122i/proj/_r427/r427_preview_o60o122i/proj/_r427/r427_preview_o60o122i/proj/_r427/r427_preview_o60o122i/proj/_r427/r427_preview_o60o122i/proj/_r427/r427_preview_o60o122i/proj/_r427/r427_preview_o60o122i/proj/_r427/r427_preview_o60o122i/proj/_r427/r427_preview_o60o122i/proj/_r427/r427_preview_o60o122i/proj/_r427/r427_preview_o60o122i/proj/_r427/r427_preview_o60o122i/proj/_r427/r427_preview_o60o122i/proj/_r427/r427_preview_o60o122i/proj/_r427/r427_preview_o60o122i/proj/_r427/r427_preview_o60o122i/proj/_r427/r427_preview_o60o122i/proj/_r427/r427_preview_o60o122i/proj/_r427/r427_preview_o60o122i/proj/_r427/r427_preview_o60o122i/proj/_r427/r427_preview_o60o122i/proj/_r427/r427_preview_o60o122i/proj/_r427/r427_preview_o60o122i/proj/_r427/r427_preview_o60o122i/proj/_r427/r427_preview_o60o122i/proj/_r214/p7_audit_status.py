# -*- coding: utf-8 -*-
"""R214 p7：如实补记审计 #689 的回收状态（failed / error_max_turns / 51 回合 / 16.87 分），
产物 a1.py+a1.txt+a1_raw.txt 完整且已被主会话逐条复算。CR 不变量不变。"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'
NOTE=('（`wait_subagents` 回收状态 **failed / error_max_turns / 51 回合 / 16.87′**：'
      '`_r214/audit/a1.py`+`a1.txt`+`a1_raw.txt` 三件产物均已落盘且内容完整（C1–C14 全 TRUE），'
      '但会话在 51 回合被轮次上限截断、未出收尾回复 ⇒ 按「产物有效、会话状态 failed」双记，不声称无瑕完成）')
JOBS=[(TIER+'/R14_COMMON.md',1081,'审计 `#689`（deepseek 只读，`_r214/audit/a1.{py,txt}`，**C1–C14 全 TRUE**'),
      (ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',337,'审计 `#689`（deepseek 只读，**C1–C14 全 TRUE**）'),
      (ROOT+'/lead/LEAD_LOCK',137,'审计 `#689`（deepseek 只读，`_r214/audit/a1.{py,txt}`）**C1–C14 全 TRUE**'),
      (TIER+'/STATUS_BOARD.md',0,'审计 `#689`（deepseek 只读）**C1–C14 全 TRUE**')]
for p,cr,anchor in JOBS:
    b=open(p,'rb').read(); assert b.count(b'\r')==cr,(p,b.count(b'\r'))
    t=b.decode('utf-8')
    assert t.count(anchor)==1,(p,anchor,t.count(anchor))
    t=t.replace(anchor,anchor+NOTE)
    open(p,'wb').write(t.encode('utf-8'))
    r=open(p,'rb').read(); assert r.count(b'\r')==cr
    print('%-30s CR=%d bytes=%d OK'%(os.path.basename(p),cr,len(r)))
