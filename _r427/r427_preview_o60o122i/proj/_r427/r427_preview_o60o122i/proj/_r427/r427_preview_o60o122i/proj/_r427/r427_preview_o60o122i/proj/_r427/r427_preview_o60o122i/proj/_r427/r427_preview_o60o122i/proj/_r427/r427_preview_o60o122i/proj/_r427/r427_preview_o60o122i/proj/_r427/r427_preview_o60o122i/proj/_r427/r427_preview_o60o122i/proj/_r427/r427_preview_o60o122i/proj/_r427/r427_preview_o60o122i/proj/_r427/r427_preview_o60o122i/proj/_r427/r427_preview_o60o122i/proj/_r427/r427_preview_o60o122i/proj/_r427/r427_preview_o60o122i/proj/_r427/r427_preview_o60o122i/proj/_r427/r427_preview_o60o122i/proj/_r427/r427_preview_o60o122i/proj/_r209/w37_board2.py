# -*- coding: utf-8 -*-
"""R209-s17 落盘 8/8：把 FACT_INDEX 收口 + 门禁重钉写进 BOARD 段末（全 LF，CR=0，<=300 行）"""
import hashlib,time
ROOT='/home/t628/projects/ra2-campaign-forge'
F=ROOT+'/lead/next_re_20261117_r14/STATUS_BOARD.md'
BAK=ROOT+'/R17_LEAD_BASELINE/STATUS_BOARD.md.before_r209s17_fi_%s.bak'%time.strftime('%Y%m%d_%H%M%S')
SEC = """
- **FACT_INDEX 收口（新增 F58）**：F58（[已证]）= 本段类工厂族、注册表与 RTTI 命名口径订正全部实测数字。版本目录 **R17_R131_FACTINDEX_V618**、sha256 `fde29e58dcc18e134aa4a372a73f25e6815a3d21e1e8f699291edbfd6155a714`、**377293 B**、**58 数据行**（F01..F58）；指针 `FACT_INDEX_CURRENT.md` V617→V618（声明轮次 R209S17）。三处同步重钉（均有 `wx` 备份）：`facts_floors.py`（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES 373930→377293 / GRADES[F58] / FLOORS[F58]=(2442,617) / D3 57→58 行 / D4 range(1,58)→range(1,59) / MASTER `0a3d41df…`→`7fdaeb26…`）、`gate_runner.py`（LEDGER→V618）、`check_disc.py`（**C16 新增第 254 节 floor 9685**，表项 245→**246** 节，`C16_FLOORS_SHA256` `7107d0f12bcf1d96…`→**`19317338bcad2b05…`**）。
- **三门禁实跑 exit 0**：`check_disc` C19 `fde29e58/377293/V618` + C20 三路一致（runner/facts/pointer 全指向 V618）+ C16 246 节 pinned 246 / unpinned 0 / min margin 0；`facts_floors` D0–D10 全 PASS（D0 `fde29e58` 命中、D3 58 行全 5 列、D4 F01..F58 ok、D5 58 事实 0 变动、D6 0 违约、D7 15 项新证据全可解析、D8 377293 达标、D9 MASTER `7fdaeb26…` 命中、D10 三处一致）；`gate_runner` G1=G2=G3=ok（G3c `fde29e58`、G3d 377293、G3e 246 节 `19317338`）。
- **门禁首跑曾 FAIL（如实记录，非「本来就绿」）**：F58 落盘后首跑 `check_disc` 报 **C16b unpinned 1 > 2？否 —— 实为 unpinned 1（未超限）但 C16 表缺 254 节**，故按纪律显式重钉 floor 9685 并重算 `C16_FLOORS_SHA256` 才绿；随后 `facts_floors` 报 **D9 MASTER 漂移**（重算 `7fdaeb26…` ≠ 钉值 `0a3d41df…`），重钉后才 PASS —— 两条都是先红后绿，不是首跑即绿。
"""
d=open(F,'rb').read()
assert d.count(b'\r')==0
print('BOARD before lines=%d'%d.count(b'\n'))
sec=SEC.encode('utf-8'); assert b'\r' not in sec
with open(BAK,'xb') as f: f.write(d)
open(F,'ab').write(sec)
rb=open(F,'rb').read()
print('BOARD after  lines=%d CR=%d'%(rb.count(b'\n'),rb.count(b'\r')))
assert rb.count(b'\r')==0 and rb.count(b'\n')<=300
assert rb.startswith(d) and rb.endswith(sec)
print('READBACK OK sha=%s'%hashlib.sha256(rb).hexdigest()[:16])
