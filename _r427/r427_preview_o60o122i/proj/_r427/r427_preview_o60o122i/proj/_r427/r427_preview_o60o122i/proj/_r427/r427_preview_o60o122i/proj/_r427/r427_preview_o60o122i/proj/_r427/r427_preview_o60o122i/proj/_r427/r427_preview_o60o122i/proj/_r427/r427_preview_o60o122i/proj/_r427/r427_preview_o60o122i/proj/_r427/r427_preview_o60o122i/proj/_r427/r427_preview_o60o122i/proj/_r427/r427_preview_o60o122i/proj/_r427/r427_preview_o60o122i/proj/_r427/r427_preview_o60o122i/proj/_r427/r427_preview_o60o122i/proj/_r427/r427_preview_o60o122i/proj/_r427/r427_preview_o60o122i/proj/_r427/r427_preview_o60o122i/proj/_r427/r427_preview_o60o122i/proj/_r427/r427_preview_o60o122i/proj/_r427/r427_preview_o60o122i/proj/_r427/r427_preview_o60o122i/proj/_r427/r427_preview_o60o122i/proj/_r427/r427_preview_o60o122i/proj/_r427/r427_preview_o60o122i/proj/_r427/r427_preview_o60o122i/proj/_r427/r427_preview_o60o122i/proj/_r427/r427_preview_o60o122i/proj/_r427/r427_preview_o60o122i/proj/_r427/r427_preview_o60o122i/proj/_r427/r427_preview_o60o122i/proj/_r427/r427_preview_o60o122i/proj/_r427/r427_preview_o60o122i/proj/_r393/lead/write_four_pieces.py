#!/usr/bin/env python3
"""R393 four-piece append with exclusive wx backups, SHA/CR assertions, single write, readback."""
import hashlib, os, datetime, json

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/R17_LEAD_BASELINE'
D = ROOT + '/lead/next_re_20261117_r14'
stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

FILES = [
    ('R14', D + '/R14_COMMON.md', 1081),
    ('LED', ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md', 337),
    ('LOCK', ROOT + '/lead/LEAD_LOCK', 137),
    ('BOARD', D + '/STATUS_BOARD.md', 0),
]

SECTIONS = {
    'R14': '''
## 2.680（2026-12-06，R393 静态二进制本体取证）
- 游戏代码问题：0xb78a80 全局位表所索引的对象由谁分配、36 字节结构字段如何写入；区分观察是是否存在解码后的静态 WRITE 目标落在该表派生对象内，以及临界区 helper 是否改用另一张 4 字节句柄表。结论 H1：0x7d3164/0x7d31fc/0x7d9465 各 push 0x480 并 call 0x7c9430，将返回基址写入 [0xb78a80] 或 [ebx*4+0xb78a80]，同时把 [0xb78b80] 计数加 0x20 并逐对象初始化 +0=-1、+4=0、+8=0、+5=0xa；字段 +0 的静态写为 0x7d951f mov [eax+esi],ebx（eax 来自 0xb78a80 槽、esi 为 (idxand31)*36），+4 写为 0x7d5674/0x7d9696，+8 写为 0x7d96eb inc [esi+8]；+0xc 无静态 MOV 存储，仅由 0x7e11f4 InitializeCriticalSection(&obj+0xc) 使用。
- 第二个独立结构：0x87c2a8 是 4 字节句柄数组，0x7cd9f5 分配 0x18 字节对象、0x7cda38 mov [esi],edi 写入该数组；0x7cda56 push dword ptr [eax*4+0x87c2a8] 调 0x7e11ec LeaveCriticalSection。它与 0xb78a80 指针表不是同一张表。三入口 0x7d94c4/0x7d96a8/0x7d9707 的步长统一为 idx/32 查表加 (idxand31)*9*4=36。
- 证据：_r393/carda/result.json（任务 2293）、_r393/cardb/result.json（2294）、_r393/audit/result.json（2295）、_r393/lead/lead_recompute.json（主会话 59/59 PASS）与 audit_subagents.json（11/11 PASS）。审计 10 项 findings 全部为 Card B 的 IAT 子项误判；主会话按 pefile 导入表复算 0x7e11e8 EnterCriticalSection、0x7e11ec LeaveCriticalSection、0x7e11f4 InitializeCriticalSection、0x7e1318 SetStdHandle、0x7e12c4 FlushFileBuffers、0x7e1200 GetLastError、0x7e11c0 SetFilePointer、0x7e1214 ExitProcess、0x7e1278 HeapAlloc、0x7e127c HeapFree，仅 0x87c2a0 未解析。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX。
''',
    'LED': '''
## §1727（2026-12-06，R393）
- 静态主攻：0xb78a80 指针表索引 36 字节对象，分配链三处 push 0x480/call 0x7c9430 并写表槽与计数；+0/+4/+8 有静态写，+0xc 仅作为临界区参数。0x87c2a8 为独立 4 字节句柄表，写点 0x7cda38，helper 0x7cda56 用 4 字节步长。三入口步长 (idxand31)*9*4=36 独立复算一致。
- 主会话 _r393/lead/lead_recompute.json 59/59 PASS：raw dword 0xb78a80=38/0xb78b80=21、全 .text 64KB 分块 1,150,117 指令中 38 命中(22/16)、11 个关键写点逐字节、16 个 rel32 重算、7 个导入槽按名解析；audit_subagents.json 11/11 确认审计 10 findings。任务 2293/2294/2295 均无 OVERTIME。数字先实测后填。
''',
    'LOCK': '''
## AAH · R17 第 393 轮（2026-12-06）· 0xb78a80 对象分配写链与双表步长实证

- 任务 2293(Card A，HY4-free 请求80/harness24轮/自报9，无OVERTIME)：H1。0x7d3164/0x7d31fc/0x7d9465 各分配 0x480 字节并写 0xb78a80 表槽，计数 [0xb78b80] 加 0x20；36 字节对象字段 +0 写于 0x7d951f、+4 于 0x7d5674/0x7d9696、+8 于 0x7d96eb，+0xc 仅经 InitializeCriticalSection。0x87c2a8 为独立 4 字节句柄数组，0x7cda38 写入。
- 任务 2294(Card B，HY4-free 请求80/harness16轮/自报8，无OVERTIME)：H1。三入口 stride=(idxand31)*9*4=36；临界区对 0x7cd9f5/0x7cda56 使用 [eax*4+0x87c2a8]。其 IAT 子项声称 8 槽全部 unresolved，被审计与主会话判定为 DISPUTED。
- 任务 2295(Audit，HY4-free 请求65/harness37轮/自报13，无OVERTIME)：A/B 主结论 CONFIRMED、全部控制 CONFIRMED、10 findings 均为 Card B IAT 子项误判；主会话按 pefile 导入表复算 10 个具名槽位 11/11 PASS，仅 0x87c2a0 真未解析。
- 主会话 _r393/lead/lead_recompute.json 59/59 PASS：raw dword 38/21、lite 全 .text 1,150,117 指令 38 命中、11 个写点字节、16 个 rel32 位移、IAT 7/8+3 槽。看板 245 行无需归档，追加后 248 行；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
    'BOARD': '''
## R393（2026-12-06）

- 静态主攻两项并复算：任务 2293(Card A，HY4-free 请求80/实际24轮/自报9，无OVERTIME)判 H1，0xb78a80 三处 0x480 分配链写表槽与计数，36 字节对象 +0/+4/+8 有静态写、+0xc 仅临界区参数；0x87c2a8 独立 4 字节句柄表由 0x7cda38 写入。
- 任务 2294(Card B，HY4-free 请求80/实际16轮/自报8，无OVERTIME)判 H1，三入口 stride=(idxand31)*9*4=36；其 IAT 子项全部 unresolved 被判 DISPUTED。
- 任务 2295(Audit，HY4-free 请求65/实际37轮/自报13，无OVERTIME)：A/B 主结论 CONFIRMED、控制全 CONFIRMED、10 findings 均为 IAT 子项。主会话 59/59 + 11/11 PASS；看板 245 行无需归档，追加后 248 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
}

log = []
for tag, path, expected_cr in FILES:
    old = open(path, 'rb').read()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == expected_cr, (tag, old_cr, expected_cr)
    bak = f'{BASE}/{stamp}_{tag}_R393.bak'
    with open(bak, 'xb') as f:
        f.write(old)
    assert hashlib.sha256(open(bak, 'rb').read()).hexdigest() == old_sha
    sec = SECTIONS[tag].encode('utf-8')
    new = old + sec
    if tag in ('R14', 'BOARD'):
        assert b'\r' not in sec, tag
    assert new.count(b'\r') == expected_cr, (tag, new.count(b'\r'))
    with open(path, 'wb') as f:
        f.write(new)
    back = open(path, 'rb').read()
    assert back == new
    assert back.count(b'\r') == expected_cr
    log.append({'tag': tag, 'path': path, 'backup': bak, 'old_sha': old_sha,
                'new_sha': hashlib.sha256(back).hexdigest(), 'cr': back.count(b'\r'),
                'lf': back.count(b'\n'), 'status': 'PASS'})

out = ROOT + '/_r393/lead/four_piece_writes.json'
json.dump({'stamp': stamp, 'writes': log}, open(out, 'w'), indent=2, ensure_ascii=False)
print(json.dumps(log, indent=2, ensure_ascii=False))
