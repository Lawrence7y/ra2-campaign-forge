# -*- coding: utf-8 -*-
import hashlib, os, time
BL='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
def sh(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def app(path, text, exp_cr):
    ts=time.strftime('%Y%m%d_%H%M%S')
    dst=BL+'/'+os.path.basename(path)+'.before_r286b_'+ts+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(path,'rb').read())
    assert sh(dst)==sh(path)
    old=open(path,'rb').read(); b0=sh(path)
    cr0=old.count(b'\r')
    assert cr0==exp_cr,(path,'CR',cr0)
    new=old+text.encode('utf-8')
    open(path,'wb').write(new)
    back=open(path,'rb').read(); assert back==new
    cr1=back.count(b'\r'); assert cr1==exp_cr
    print('%-40s %s -> %s CR %d->%d +%dB'%(os.path.basename(path),b0[:12],sh(path)[:12],cr0,cr1,len(new)-len(old)))

S2 = """
**N · 门禁收口（本轮实测）.** 新增 2.330 使 C16b 未钉节数达 1（317 -> 318 节中已钉 317），仍在 `C16_UNPINNED_MAX=2` 之内；为免下一轮触顶，本轮按既有规则（实测字节下取整一半，与 325/326 同法）显式重钉 2.330 一节：`330: 4407`（实测 8814 B），条目 317 -> 318，`C16_FLOORS_SHA256` `07d4c0c2…` -> `63334c30…`；重钉前先在 `R17_LEAD_BASELINE/check_disc.py.before_r286_C16_20261201_132150.bak` 留独占备份，并用改前的规范化串复算确认旧 sha 与旧表自洽（不是事后拟合）。重钉后 `check_disc` exit 0（31 项 live check、C16 318 节全钉、unpinned 0）、`_r161/gate_runner.py` G1/G2/G3 全 ok（G3e 由表重算 318 节得同一 sha）、`_r160/facts_floors.py` D0..D10 全 PASS（台账仍 V644：items 567 / uniq 457 / total 521557 / master 8b772d9a…），五闸不变量全 True（R14_COMMON CR=1081、LEDGER CR=337、LEAD_LOCK CR=137、STATUS_BOARD CR=0 248 行、BOARD_ARCHIVE CR=2952）。
"""
LED = """
**门禁.** 本轮 C16 重钉一节 `330: 4407`（实测 8814 B，规则 = 字节下取整一半），条目 317 -> 318，`C16_FLOORS_SHA256` 07d4c0c2… -> 63334c30…；重钉前留 `R17_LEAD_BASELINE/check_disc.py.before_r286_C16_20261201_132150.bak` 并用旧规范化串复算验证旧 sha 自洽。重钉后 check_disc exit 0（31 项 live check、C16 318 节全钉 unpinned 0）、gate_runner G1/G2/G3 全 ok、facts_floors D0..D10 全 PASS。
"""
LOCK = """
**J · 门禁.** C16 重钉 `330: 4407`（实测 8814 B 的一半下取整），条目 317 -> 318，`C16_FLOORS_SHA256` 07d4c0c2 -> 63334c30；重钉前留独占备份并复算旧 sha 自洽。重钉后 check_disc exit 0（31 项 live check、318 节全钉 unpinned 0）、gate_runner G1/G2/G3 ok、facts_floors D0..D10 PASS；五闸不变量全 True（看板 248 行）。
"""
BOARD = """- 门禁收口：新增 2.330 一节后 C16 显式重钉 `330: 4407`（实测 8814 B 下取整一半），条目 317 -> 318，`C16_FLOORS_SHA256` 07d4c0c2… -> 63334c30…；重钉前在 `R17_LEAD_BASELINE/check_disc.py.before_r286_C16_20261201_132150.bak` 留独占备份并用旧规范化串复算验证旧 sha 自洽。重钉后 `check_disc` **exit 0**（31 项 live check、C16 318 节全钉 unpinned 0）、`_r161/gate_runner.py` G1/G2/G3 全 ok、`_r160/facts_floors.py` D0..D10 全 PASS（台账仍 V644：items 567 / uniq 457 / total 521557 / master 8b772d9a…）；五闸不变量全 True（R14_COMMON CR=1081、LEDGER CR=337、LEAD_LOCK CR=137、看板 CR=0 **248 行**、归档 CR=2952）
"""
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
app(P+'/R14_COMMON.md', S2, 1081)
app('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', LED, 337)
app('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', LOCK, 137)
app(P+'/STATUS_BOARD.md', BOARD, 0)
print('GATE NOTES APPENDED')
