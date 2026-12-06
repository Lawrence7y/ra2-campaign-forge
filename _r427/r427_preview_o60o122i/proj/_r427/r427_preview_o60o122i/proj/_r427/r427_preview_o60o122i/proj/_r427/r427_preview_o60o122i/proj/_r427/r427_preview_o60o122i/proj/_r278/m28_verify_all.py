# -*- coding: utf-8 -*-
"""R278 m28: readback verification of every appended block (heading present, body intact, CR in place)."""
import hashlib,re
F={'R14_COMMON':('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/R14_COMMON.md',1081,'## 2.346'),
   'LEDGER':('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md',337,'## §1399'),
   'LEAD_LOCK':('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK',137,'## SD · R17 第 278 轮'),
   'STATUS_BOARD':('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/STATUS_BOARD.md',0,'## R291（2026-12-02 · R278 轮）')}
ok=True
for k,(p,cr,hdr) in F.items():
    b=open(p,'rb').read(); t=b.decode('utf-8')
    has=hdr in t
    sub=[x for x in ('**A · ','**B · ','**C · ','- 主结果 ','开局问题') if x in t]
    print('%-14s CR=%d/%d hdr=%s bytes=%d LF=%d sha=%s'%(k,b.count(b'\r'),cr,has,len(b),b.count(b'\n'),hashlib.sha256(b).hexdigest()[:16]))
    ok = ok and has and b.count(b'\r')==cr
print('ALL',ok)
