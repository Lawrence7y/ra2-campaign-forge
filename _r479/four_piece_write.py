#!/usr/bin/env python3
"""R479 四件套写入：wx 独占备份 -> 断言旧 sha256/CR -> 一次性写入 -> 回读校验。"""
from pathlib import Path
import hashlib, os, sys, time

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TIER = ROOT / 'lead/next_re_20261117_r14'
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d%H%M%S')

R14_ADD = """## 2.767
- R479 静态主攻：两张 HY4-free 执行卡 2579（22 轮/3.43 分）与 2580（38 轮/11.65 分，re-tool 权威标记 OVERTIME）交付 _r479/cardA 与 cardB。GetLastError 槽 0x7E1200（idx76/hint0x11a）裸锚 ff1500127e00 实测 71 处真实 ff15 call，14 处具体 Win32 错误码比较（0xb7/0x15/0x3e4/0x3e5/0x7a）；GetProcAddress 槽 0x7E1250（idx96/hint0x13e）裸锚 4 处真实 call，其中 0x6BC391/0x7CEB14 为 test eax 后 call eax 动态解析链；均判 H2，H3 否定，函数入口归属层面仍保留 H4。WaitForSingleObject 槽 0x7E11DC 裸锚 20 处真实 call，常见 dwMilliseconds 0x1388/0x2710/0x7530、14 处 cmp eax,0x102（WAIT_TIMEOUT），仅 0x7B9541↔0x7B959D 有同函数证据；GetCurrentProcessId 槽 0x7E12E8 无 ff15 裸锚但有 2 处 ff25 尾调 0x7D5719/0x7DCF22（前者 1 个 E8 入站），按真实 IAT 调用入口判 H2、调用方入站仍缺稳定证据。与 R478 WaitForMultipleObjects/GetCurrentThreadId 站点均无共享函数入口证据，不臆断同步链。错锚 +1/+2、末字节 01、deadbeef 反控全 0，HeapFree/GetCurrentThreadId/WaitForMultipleObjects 正控复现。主会话规则 D 复算 68/68 PASS，落 _r479/main_recompute.py/.txt/.json。未改 EXE/FACT_INDEX/DISC_RECHECK/判据；未启动 gamemd.exe、未整段 detail、收口无孤儿。
"""

LEDGER_ADD = """## §1813
- R479 静态主攻按 KERNEL32 IAT 逐点闭合 GetLastError/GetProcAddress/WaitForSingleObject/GetCurrentProcessId 四槽，证据落 _r479/cardA、cardB；主会话规则 D 独立复算 68/68 PASS，函数入口与运行期对象身份仍列缺稳定证据/留 win-main，判据与 FACT_INDEX 未改。
"""

LOCK_ADD = """## ADP · R17 第 479 轮（2026-12-07）· KERNEL32 四槽静态 IAT 调用链闭合与规则D复算
- 派发 2579/2580 两张 HY4-free 执行卡（各申请 80 轮）：2579 succeeded 22 轮/3.43 分；2580 succeeded 38 轮/11.65 分，权威返回 OVERTIME。两卡交付 cardA/cardB 的 summary/evidence/forensic 三件并自测通过（27/27、28/28）。
- GetLastError 0x7E1200 71 处真实 ff15 call、14 处错误码比较；GetProcAddress 0x7E1250 4 处真实 call、2 处 call eax 动态解析；WaitForSingleObject 0x7E11DC 20 处真实 call、14 处 WAIT_TIMEOUT 消费；GetCurrentProcessId 0x7E12E8 两处 ff25 尾调（0x7D5719/0x7DCF22），H2 成立但调用方入站仍缺稳定证据。
- 主会话独立复算 _r479/main_recompute.py 68/68 PASS；文件 SHA、PE import、裸锚计数、错锚/坏字节/deadbeef 反控、HeapFree 正控、逐站点 detail 与错误码/call eax 消费全部复现。写入只用 wx 备份+sha/CR 断言，C16 显式重钉 2.767 节；门禁 rc=0/hollow=0/unpinned=0，五项 CR OK。
"""

BOARD_ADD = """## R479 · 2026-12-07
- 2579/2580 两张 HY4-free 执行卡：GetLastError 0x7E1200 裸锚 71 处（14 处错误码比较），GetProcAddress 0x7E1250 裸锚 4 处（2 处 call eax 动态解析），WaitForSingleObject 0x7E11DC 裸锚 20 处，GetCurrentProcessId 0x7E12E8 两处 ff25 尾调 0x7D5719/0x7DCF22；四槽判 H2，入口级与运行期身份仍缺稳定证据。
- 2580 权威标记 OVERTIME（38 轮/11.65 分 vs 预算 8 分）；主会话规则 D 复算 68/68 PASS。看板 258 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.767 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
"""

JOBS = [
    ('R14', TIER/'R14_COMMON.md', R14_ADD, 1081, 767, 897),
    ('LEDGER', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', LEDGER_ADD, 337, None, None),
    ('LOCK', ROOT/'lead/LEAD_LOCK', LOCK_ADD, 137, None, None),
    ('BOARD', TIER/'STATUS_BOARD.md', BOARD_ADD, 0, None, None),
]

def sha(b):
    return hashlib.sha256(b).hexdigest()

def append_file(label, path, addition, expected_cr, floor_id=None, floor_val=None):
    old = path.read_bytes()
    old_sha = sha(old)
    cr = old.count(b'\r')
    assert cr == expected_cr, (path, cr, expected_cr)
    new = old + addition.encode('utf-8')
    if expected_cr == 0:
        assert b'\r' not in addition.encode('utf-8')
    bak = BASE / f'r479_{STAMP}_{path.name.replace('.', '_')}.bak'
    with bak.open('xb') as f:
        f.write(old)
    assert sha(bak.read_bytes()) == old_sha
    with path.open('wb') as f:
        f.write(new)
    got = path.read_bytes()
    assert got == new
    assert got.count(b'\r') == expected_cr
    # floor is measured on final section body; assert it is >= pinned floor
    if floor_id is not None:
        marker = f'## 2.{floor_id}'.encode()
        i = got.rfind(marker)
        assert i >= 0
        j = got.find(b'\n## ', i+1)
        body = got[i:] if j < 0 else got[i:j]
        size = len(body)
        assert size >= floor_val, (floor_id, size, floor_val)
    else:
        size = None
    return {'path': str(path), 'old_sha': old_sha, 'new_sha': sha(got), 'old_cr': cr,
            'new_cr': got.count(b'\r'), 'new_lines': got.count(b'\n'), 'backup': str(bak), 'floor_size': size}

def main():
    done = [append_file(*j) for j in JOBS]
    if done[-1]['new_lines'] >= 260:
        raise SystemExit('board reached archive threshold; archive first')
    (ROOT/'_r479/four_piece_write.json').write_text(__import__('json').dumps(done,indent=2)+'\n')
    for d in done:
        print(d['path'].split('/')[-1], d['old_sha'][:12], '->', d['new_sha'][:12],
              'CR', d['old_cr'], '->', d['new_cr'], 'lines', d['new_lines'], 'floor', d['floor_size'])

if __name__ == '__main__':
    main()
