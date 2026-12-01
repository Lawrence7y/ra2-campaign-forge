# -*- coding: utf-8 -*-
import hashlib, os, time
BL='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
def sh(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def app(path, text, exp_cr, tag):
    ts=time.strftime('%Y%m%d_%H%M%S')
    dst=BL+'/'+os.path.basename(path)+'.before_r287b_'+tag+'_'+ts+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(path,'rb').read())
    assert sh(dst)==sh(path)
    old=open(path,'rb').read(); cr0=old.count(b'\r'); assert cr0==exp_cr
    new=old+text.encode('utf-8'); open(path,'wb').write(new)
    back=open(path,'rb').read(); assert back==new and back.count(b'\r')==exp_cr
    print('%-34s CR %d->%d +%dB'%(os.path.basename(path),cr0,back.count(b'\r'),len(new)-len(old)))
S2 = """
**N · 门禁收口（本轮实测）.** 新增 2.331 后 C16 未钉节数达 1，为免触顶按既有规则（实测字节下取整一半，与 325..330 同法）显式重钉 `331: 4377`（实测 8755 B），条目 318 -> 319，`C16_FLOORS_SHA256` `63334c30…` -> `690efae6…`；重钉前在 `R17_LEAD_BASELINE/check_disc.py.before_r287_C16_20261201_135332.bak` 留独占备份，并用改前规范化串复算确认旧 sha `63334c30…` 与旧表（318 节）自洽（不是事后拟合）。另按看板上限规则把最早两段（R271、R275）搬入 `BOARD_ARCHIVE.md`，归档 CR 仍 2952。重钉后 `check_disc` **exit 0**（31 项 live check、C16 319 节全钉、unpinned 0、min margin 0）、`_r161/gate_runner.py` G1/G2/G3 全 ok（G3e 由表重算 319 节得同一 sha `690efae6…`）、`_r160/facts_floors.py` D0..D10 全 PASS（台账仍 V644：items 567 / uniq 457 / total 521557 / master `8b772d9a…`）；五闸不变量全 True（R14_COMMON CR=1081、LEDGER CR=337、LEAD_LOCK CR=137、STATUS_BOARD CR=0 **219 行**、BOARD_ARCHIVE CR=2952）。
"""
LED = """
**门禁.** 本轮 C16 重钉一节 `331: 4377`（实测 8755 B，规则 = 字节下取整一半），条目 318 -> 319，`C16_FLOORS_SHA256` `63334c30…` -> `690efae6…`；重钉前留 `R17_LEAD_BASELINE/check_disc.py.before_r287_C16_20261201_135332.bak` 并用旧规范化串复算验证旧 sha 自洽；同时把看板最早两段（R271、R275）搬入归档（归档 CR 仍 2952）。重钉后 check_disc exit 0（31 项 live check、C16 319 节全钉 unpinned 0）、gate_runner G1/G2/G3 全 ok（G3e 319 节同 sha）、facts_floors D0..D10 全 PASS（台账仍 V644：items 567 / uniq 457 / total 521557 / master 8b772d9a…）。
"""
LOCK = """
**H · 门禁.** C16 重钉 `331: 4377`（实测 8755 B 的一半下取整），条目 318 -> 319，`C16_FLOORS_SHA256` 63334c30 -> 690efae6；重钉前留独占备份并用旧规范化串复算旧 sha 自洽。看板最早两段（R271、R275）搬入归档，归档 CR 仍 2952。重钉后 check_disc exit 0（31 项 live check、319 节全钉 unpinned 0）、gate_runner G1/G2/G3 ok（G3e 319 节同 sha）、facts_floors D0..D10 PASS；五闸不变量全 True（看板 219 行）。
"""
BOARD = """- 门禁收口：新增 2.331 后 C16 显式重钉 `331: 4377`（实测 8755 B 下取整一半），条目 318 -> 319，`C16_FLOORS_SHA256` `63334c30…` -> `690efae6…`；重钉前在 `R17_LEAD_BASELINE/check_disc.py.before_r287_C16_20261201_135332.bak` 留独占备份并用旧规范化串复算验证旧 sha 自洽。另按看板上限规则把最早两段（R271、R275）搬入 `BOARD_ARCHIVE.md`（归档 CR 仍 2952）。重钉后 `check_disc` **exit 0**（31 项 live check、C16 319 节全钉 unpinned 0、min margin 0）、`_r161/gate_runner.py` G1/G2/G3 全 ok（G3e 由表重算 319 节得同一 sha）、`_r160/facts_floors.py` D0..D10 全 PASS（台账仍 V644：items 567 / uniq 457 / total 521557 / master 8b772d9a…）；五闸不变量全 True（R14_COMMON CR=1081、LEDGER CR=337、LEAD_LOCK CR=137、看板 CR=0 **219 行**、归档 CR=2952）
"""
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
app(P+'/R14_COMMON.md', S2, 1081, 'R14')
app('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', LED, 337, 'LED')
app('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', LOCK, 137, 'LOCK')
app(P+'/STATUS_BOARD.md', BOARD, 0, 'BOARD')
print('GATE NOTES APPENDED')
