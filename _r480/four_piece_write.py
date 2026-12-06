#!/usr/bin/env python3
"""R480 四件套写入：wx 独占备份 -> 断言旧 sha256/CR -> 一次性写入 -> 回读校验。"""
from pathlib import Path
import hashlib, json, os, re, sys, time

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TIER = ROOT / 'lead/next_re_20261117_r14'
BASE = ROOT / 'R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%d%H%M%S')

R14_ADD = """## 2.768
- R480 静态主攻：2582 HY4-free 执行卡（29 轮/9.38 分，权威 OVERTIME）与 2584 收敛卡（15 轮/5.97 分，无 OVERTIME）交付 _r480/cardA、cardB 的 summary/evidence/forensic；2583 首次 cardB 61 轮 error_max_turns 失败，已如实记录，改用收敛卡完成。SetLastError 槽 0x7E12B4（idx121/hint0x271）唯一真实 ff15 call @0x7D1467，宿主函数入口 0x7D140B、18 个 E8 入站，错误码来自 stdcall 入参 push edi（跨函数定值未取得），另 0x7DCED4 为 ff25 尾调 thunk，判 H2。GetModuleHandleA 槽 0x7E1240（idx92/hint0x126）三处真实 ff15 call @0x48DD66/0x7CD8E3/0x7CEB04，0x7CEB04 入口 0x7CEAFF、push 0x7F988C（KERNEL32 字符串），返回 test eax 后二次 API 与 call eax 消费，另 0x7C8404 ff25 尾调，判 H2；0x48DD66/0x7CD8E3 入口仍缺稳定证据。LoadLibraryA 槽 0x7E1220（idx84/hint0x1c2）三处真实 call @0x4AECD8/0x4C860E/0x7DAEB1，GetModuleFileNameA 槽 0x7E11A8（idx54/hint0x124）七处真实 call @0x4C86D1/0x6BB3AE/0x6BBFDB/0x6C7786/0x74FDEF/0x7D5B9C/0x7D5F9E，均判 H2。LoadLibraryA@0x4AECD8 与 R479 GetProcAddress@0x4AECEA 距离 +0x12、两址之间 raw C3/CC 全 0、16 种对齐中 15 种两址均落在真实指令边界，判同一函数动态解析链；两 API 另有 ff25 尾调 @0x7C8446/0x7C8476。修正 R479 调度卡地址笔误：0x48ECEA 字节 7e00eb0233c0 非 GetProcAddress，正确站点 0x4AECEA 字节 ff1550127e00。错锚 +1/+2、末字节 01、deadbeef 反控全 0，HeapFree 正控 ff15=4/ff25=1。主会话规则 D 独立复算 140/140 PASS，落 _r480/main_recompute.py/.txt/.json。未改 EXE/FACT_INDEX/DISC_RECHECK/判据；未启动 gamemd.exe、未整段 detail、无孤儿。
"""

LEDGER_ADD = """## §1814
- R480 静态主攻按 KERNEL32 IAT 逐点闭合 SetLastError/GetModuleHandleA/LoadLibraryA/GetModuleFileNameA 四槽，证据落 _r480/cardA、cardB；主会话规则 D 独立复算 140/140 PASS，LoadLibraryA@0x4AECD8 与 GetProcAddress@0x4AECEA 同一动态解析链成立，函数入口级与运行期定值仍列缺稳定证据/留 win-main，判据与 FACT_INDEX 未改。
"""

LOCK_ADD = """## ADQ · R17 第 480 轮（2026-12-07）· KERNEL32 四槽静态 IAT 调用链闭合与规则D复算
- 2582 HY4-free 执行卡（29 轮/9.38 分/OVERTIME）交付 _r480/cardA，2583 首次 cardB（61 轮 error_max_turns 失败），2584 收敛卡（15 轮/5.97 分无 OVERTIME）交付 _r480/cardB；三件均落盘，权威轮次如实记录。
- SetLastError 0x7E12B4 唯一真实 call@0x7D1467（入口 0x7D140B、18 个 E8 入站，错误码来自入参），GetModuleHandleA 0x7E1240 三处真实 call，LoadLibraryA 0x7E1220 三处、GetModuleFileNameA 0x7E11A8 七处真实 call，均判 H2；四槽错锚/坏字节/deadbeef 反控全 0，HeapFree 正控复现。LoadLibraryA@0x4AECD8 与 R479 GetProcAddress@0x4AECEA 判同一函数动态解析链；修正调度卡 0x48ECEA 笔误。
- 主会话规则 D 复算 _r480/main_recompute.py 140/140 PASS；写入只用 wx 备份+sha/CR 断言，C16 显式重钉 2.768 节并重钉 sha；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 业务判据；未启动 gamemd.exe、无孤儿。
"""

BOARD_ADD = """## R480 · 2026-12-07
- 2582/2584 两张 HY4-free 执行卡（2582 OVERTIME 29 轮，2584 15 轮）交付 cardA/cardB；2583 首次失败 error_max_turns。SetLastError 0x7E12B4 唯一真实 call@0x7D1467；GetModuleHandleA 0x7E1240 三处、LoadLibraryA 0x7E1220 三处、GetModuleFileNameA 0x7E11A8 七处真实 call，均 H2；LoadLibraryA@0x4AECD8 与 GetProcAddress@0x4AECEA 同一动态解析链。
- 修正 R479 卡面 0x48ECEA 笔误（正确 0x4AECEA）；主会话规则 D 复算 140/140 PASS。四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.768 节并重钉 sha；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。
"""

JOBS = [
    ('R14', TIER/'R14_COMMON.md', R14_ADD, 1081),
    ('LEDGER', ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', LEDGER_ADD, 337),
    ('LOCK', ROOT/'lead/LEAD_LOCK', LOCK_ADD, 137),
    ('BOARD', TIER/'STATUS_BOARD.md', BOARD_ADD, 0),
]

def sha(b): return hashlib.sha256(b).hexdigest()

def append_file(label, path, addition, expected_cr):
    old = path.read_bytes(); old_sha = sha(old)
    cr = old.count(b'\r')
    assert cr == expected_cr, (path, cr, expected_cr)
    add_b = addition.encode('utf-8')
    assert b'\r' not in add_b if expected_cr == 0 else True
    new = old + add_b
    bak = BASE / f'r480_{STAMP}_{path.name.replace(".", "_")}.bak'
    with bak.open('xb') as f: f.write(old)
    assert sha(bak.read_bytes()) == old_sha
    with path.open('wb') as f: f.write(new)
    got = path.read_bytes()
    assert got == new and got.count(b'\r') == expected_cr
    return {'path':str(path),'old_sha':old_sha,'new_sha':sha(got),'old_cr':cr,'new_cr':got.count(b'\r'),
            'new_lines':got.count(b'\n'),'backup':str(bak)}

def main():
    done=[append_file(*j) for j in JOBS]
    if done[-1]['new_lines'] >= 260: raise SystemExit('board reached archive threshold; archive first')
    (ROOT/'_r480/four_piece_write.json').write_text(json.dumps(done,indent=2)+'\n')
    for d in done:
        print(d['path'].split('/')[-1],d['old_sha'][:12],'->',d['new_sha'][:12],'CR',d['old_cr'],'->',d['new_cr'],'lines',d['new_lines'])

if __name__=='__main__': main()
