# -*- coding: utf-8 -*-
"""R209-s17 落盘 8b：修正 BOARD 段末「门禁首跑」表述（原文写成 C16 FAIL，实测是 C16 unpinned=1 在限内、门禁本就 exit 0）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
BAK=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s17_fix_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
d=open(F,'rb').read(); assert d.count(b'\r')==0
OLD = ('- **门禁首跑曾 FAIL（如实记录，非「本来就绿」）**：F58 落盘后首跑 `check_disc` 报 **C16b unpinned 1 > 2？否 —— 实为 unpinned 1（未超限）但 C16 表缺 254 节**，故按纪律显式重钉 floor 9685 并重算 `C16_FLOORS_SHA256` 才绿；随后 `facts_floors` 报 **D9 MASTER 漂移**（重算 `7fdaeb26…` ≠ 钉值 `0a3d41df…`），重钉后才 PASS —— 两条都是先红后绿，不是首跑即绿。\n')
NEW = ('- **门禁先红后绿（如实记录，不写成「首跑即绿」）**：§2.254 追加后首次 `check_disc` **exit 0 但报 C16 unpinned 1（限内 2）** —— 即门禁当时没 FAIL，是新节 254 尚未入 floor 表；按纪律显式重钉 floor 9685 并把表项由 245 扩到 **246**、重算 `C16_FLOORS_SHA256` 由 `7107d0f1…`→`19317338…`，重钉后 unpinned 归 **0**、min margin 0。随后 `facts_floors` 首跑 **真 FAIL**：**D9 MASTER 漂移**（重算 `7fdaeb26…` ≠ 钉值 `0a3d41df…`），重钉 MASTER 后才 PASS。两条都要说清：一条是「限内未红但需主动重钉」，一条是「真红后重钉转绿」。\n')
assert OLD.encode('utf-8') in d
with open(BAK,'xb') as f: f.write(d)
nb=d.replace(OLD.encode('utf-8'),NEW.encode('utf-8'))
assert b'\r' not in nb
open(F,'wb').write(nb)
rb=open(F,'rb').read()
print('BOARD lines=%d CR=%d bytes=%d'%(rb.count(b'\n'),rb.count(b'\r'),len(rb)))
assert rb.count(b'\r')==0 and rb.count(b'\n')<=300
print('READBACK OK sha=%s'%hashlib.sha256(rb).hexdigest()[:16])
