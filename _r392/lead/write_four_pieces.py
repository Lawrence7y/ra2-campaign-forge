#!/usr/bin/env python3
"""R392 four-piece append with exclusive backups, SHA/CR assertions, single write, readback."""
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
## 2.679（2026-12-06，R392 静态二进制本体取证）
- 游戏代码问题：0x7d94c4/0x7d96a8/0x7d9707 三入口是否共享同一虚表/对象模型；区分观察是各入口首 128 字节内的 [reg+imm] 字段偏移与 FF /2 间接调用槽位。结论 H2：三者不是同一 vtable 模式。0x7d94c4 走位表 [0xb78a80+eax*4] 与槽比较 [eax+esi],-1，调用 FF /2 [0x7e1318]；0x7d96a8 在 0x7d96b7 加载 [0xb78a80+ecx*4] 并读取 [esi+8]/[esi+0xc]，调用 [0x7e11e8]/[0x7e11f4]；0x7d9707 在 0x7d9716 加载 [0xb78a80+ecx*4] 后 lea [ecx+eax*4+0xc]，调用 [0x7e11ec]。均为绝对 IAT 间接调用，而非 mov eax,[ecx+imm]; call [eax+idx] 形式。
- 0x87c2a4 静态写路径独立复核：全文件 raw dword 仅四处（0x3d5f08/0x3d5f79/0x3d94f3/0x3d9576），均在指令起点 VA-2 处解码为 83 3d a4 c2 87 00 01 = cmp dword ptr [0x87c2a4],1（READ）；64KB 分块 disasm_lite 全 .text 1,150,117 条指令中 4 命中、0 立即数装载、0 写编码，H2 无静态可定位写路径。
- 证据：_r392/carda/result.json（A，HY4-free 任务 2289）、_r392/cardb/result.json（B，HY4-free 任务 2290）、_r392/audit/result.json（审计，HY4-free 任务 2291）、_r392/lead/lead_recompute.json（主会话 35/35 PASS）。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX。
''',
    'LED': '''
## §1726（2026-12-06，R392）
- 静态主攻：三入口 0x7d94c4/0x7d96a8/0x7d9707 的字段偏移与间接调用槽位实证判 H2，三者共享全局位表 0xb78a80 索引方式但字段/槽位不同；0x7d96a8 的 ret 位于 0x7d9706，0x7d9716 的 vtable 式模式归属 0x7d9707。
- 静态复核：0x87c2a4 四处 raw dword 全为 cmp READ，全 .text 64KB 分块扫描 1,150,117 指令中 4 命中、0 立即数装载、0 写指令，H2。
- 主会话独立复算 35/35 PASS；审计 13/13 控制 CONFIRMED、0 findings。任务 2289/2290/2291 均无 OVERTIME。数字先实测后填。
''',
    'LOCK': '''
## AAG · R17 第 392 轮（2026-12-06）· 三入口字段实证与 0x87c2a4 写路径独立复核

- 任务 2289(Card A，HY4-free 80申请/harness20轮/自报10，无OVERTIME)：H2。三入口不共享单一 vtable；0x7d94c4 用位表 [0xb78a80+idx*4] 与 [eax+esi],-1 槽比较后调 [0x7e1318]，0x7d96a8 用 [esi+8]/[esi+0xc] 并调 [0x7e11e8]/[0x7e11f4]，0x7d9707 用 lea [ecx+eax*4+0xc] 并调 [0x7e11ec]。卡片正控制字节错配被如实标记为 MISMATCH，未伪造结论。
- 任务 2290(Card B，HY4-free 80申请/harness11轮/自报5，无OVERTIME)：H2。0x87c2a4 全文件 4 处 raw dword 全为 cmp READ，全 .text 分块 1,150,117 指令中 4 命中、0 立即数装载、0 静态写。
- 任务 2291(Audit，HY4-free 请求65/harness45轮/自报40/SUMMARY写12，无OVERTIME)：A 三入口 CONFIRMED、B CONFIRMED、13/13 控制 CONFIRMED、0 findings；确认 R391 的 0x7e2aac jo 例外。
- 主会话 _r392/lead/lead_recompute.json 35/35 PASS：三入口 bytes16、函数边界 0x7d9706 ret、11 个 rel32 位移与调用者 census（2/4/5）、raw 四处、四条 cmp READ、分块扫描计数、负控与符号表全复算。看板先归档 R349/R350 两段后 239 行，追加后 243 行；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
    'BOARD': '''
## R392（2026-12-06）

- 静态主攻两项并复算：任务 2289(Card A，HY4-free 请求80/实际20轮/自报10，无OVERTIME)卡片正控制错配如实记录，按真实字节判 H2：0x7d94c4/0x7d96a8/0x7d9707 不共享单一 vtable，0x7d96a8 ret 在 0x7d9706、0x7d9716 模式归属 0x7d9707。
- 任务 2290(Card B，HY4-free 请求80/实际11轮/自报5，无OVERTIME)判 H2：0x87c2a4 四处 raw dword 全为 cmp READ，全 .text 64KB 分块 1,150,117 指令中 0 立即数装载/0 写指令。
- 任务 2291(Audit，HY4-free 请求65/实际45轮/自报40/SUMMARY写12，无OVERTIME)：A/B CONFIRMED、13/13 控制 CONFIRMED、0 findings。主会话 35/35 PASS；看板先归档 R349/R350 两段至 239 行，追加后 243 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
}

log = []
for tag, path, expected_cr in FILES:
    old = open(path, 'rb').read()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == expected_cr, (tag, old_cr, expected_cr)
    bak = f'{BASE}/{stamp}_{tag}_R392.bak'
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
    assert hashlib.sha256(back).hexdigest() == hashlib.sha256(new).hexdigest()
    assert back.count(b'\r') == expected_cr
    log.append({'tag': tag, 'path': path, 'backup': bak, 'old_sha': old_sha,
                'new_sha': hashlib.sha256(back).hexdigest(), 'cr': back.count(b'\r'),
                'lf': back.count(b'\n'), 'status': 'PASS'})

out = ROOT + '/_r392/lead/four_piece_writes.json'
json.dump({'stamp': stamp, 'writes': log}, open(out, 'w'), indent=2, ensure_ascii=False)
print(json.dumps(log, indent=2, ensure_ascii=False))
