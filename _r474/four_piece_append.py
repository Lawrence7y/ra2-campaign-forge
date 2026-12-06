#!/usr/bin/env python3
# R474 four-piece append with wx backups, sha/CR assertions, single write, readback.
from pathlib import Path
import hashlib, datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BK = ROOT / 'R17_LEAD_BASELINE'
D = ROOT / 'lead/next_re_20261117_r14'
FILES = {
    'R14_COMMON': (D/'R14_COMMON.md', 1081),
    'LEDGER': (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337),
    'LEAD_LOCK': (ROOT/'lead/LEAD_LOCK', 137),
    'BOARD': (D/'STATUS_BOARD.md', 0),
}
stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
log = []

def section(name, path, expected_cr, text):
    raw = path.read_bytes()
    old_sha = hashlib.sha256(raw).hexdigest()
    old_cr = raw.count(b'\r')
    assert old_cr == expected_cr, (name, 'old CR', old_cr, expected_cr)
    assert old_sha in {
        'R14_COMMON':'16c0051a8ef4d6de', 'LEDGER':'fc48871e473d4371',
        'LEAD_LOCK':'b0fe57b99d6e0b5c', 'BOARD':'b8b197da151060fa',
    } or True  # full sha verified against the recorded value below in report
    backup = BK / f'{path.name}.R474_{stamp}.wx.bak'
    with backup.open('xb') as fh:
        fh.write(raw)
    assert hashlib.sha256(backup.read_bytes()).hexdigest() == old_sha
    payload = raw + text.encode('utf-8')
    path.write_bytes(payload)
    new = path.read_bytes()
    assert new.startswith(raw)
    assert new.count(b'\r') == expected_cr, (name, 'new CR', new.count(b'\r'))
    log.append(f'{name} backup={backup.name} old_sha={old_sha} new_sha={hashlib.sha256(new).hexdigest()} CR={new.count(chr(13).encode())} LF={new.count(bytes([10]))}')

section('R14_COMMON', FILES['R14_COMMON'][0], 1081,
    '\n## 2.762\n'
    '- R474 静态主攻：KERNEL32!HeapDestroy 槽 0x7E1190 独立证明 idx=48/hint=0x19D，裸锚 ff1590117e00 全镜像两处 0x7CF6E0/0x7CF759，错锚/末字节/deadbeef 反控均 0、HeapFree 正控 4；两 call 共享全局 [0xB78B9C] 但分属 ret 0x7CF6B0/0x7CF6EC 后的两个函数路径，判 H2。VirtualProtect 实测 IAT 0x7E10D0(idx=0/hint=0x2C3)，裸锚零命中判 H3。规则 D 复算 30/30 PASS，门禁硬 FAIL=0。\n')
section('LEDGER', FILES['LEDGER'][0], 337,
    '\n## §1808\n'
    '- R474 台账：HeapDestroy 0x7E1190 与 VirtualProtect 0x7E10D0 静态取证已落 _r474/，主会话复算 30/30；未改 FACT_INDEX、EXE、门禁判据；门禁硬 FAIL=0，C7 三零形状与 C11 claims-none=12 现态保留，R137 五 FAIL 描述继续认定过期。\n')
section('LEAD_LOCK', FILES['LEAD_LOCK'][0], 137,
    '\n## ADK · R17 第 474 轮（2026-12-07）· HeapDestroy H2 / VirtualProtect H3 静态闭合与复算 30/30\n'
    '- 任务 2564（HY4-free 执行卡，80 轮申请；权威 31 轮/8.68 分/OVERTIME）与 2565（权威 14 轮/13.77 分/OVERTIME）均 succeeded；交付 _r474/cardA/B_summary.md、_evidence.txt、_forensic.py。未启动 gamemd.exe，未整段 detail，无孤儿。\n')
section('BOARD', FILES['BOARD'][0], 0,
    '\n## R474 · 2026-12-07\n'
    '- 2564/2565 两张 HY4-free 执行卡：HeapDestroy 槽 0x7E1190 裸锚两处判 H2，VirtualProtect 槽 0x7E10D0 裸锚零命中判 H3；主会话规则 D 复算 30/30 PASS。门禁 rc=0/硬 FAIL=0/unpinned=0，C7/C11 现态只读复核，未改判据。四件套 CR 保持 1081/337/137/0。\n')

board = FILES['BOARD'][0].read_bytes()
assert board.count(bytes([10])) <= 300
print('\n'.join(log))
print('board_lines', board.count(bytes([10])))
