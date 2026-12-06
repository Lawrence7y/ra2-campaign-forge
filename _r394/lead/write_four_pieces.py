#!/usr/bin/env python3
"""R394 four-piece append with exclusive wx backups, SHA/CR assertions, single write, readback."""
import hashlib, datetime, json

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
## 2.681（2026-12-06，R394 静态二进制本体取证）
- 游戏代码问题一：R393 所记 0x7c9430 分配链是否真有跨函数静态边并到达底层原语。区分观察是解码后的直接 call 边与其目标字节。结论 H1 核心成立：0x7c9430 的 e803000000 call 0x7c9442，0x7c9442 的 e882720000 call 0x7d06e8；0x7d06e8 为 a1c882b700 mov eax,[0xb782c8] 后 ffd0 call eax，即全局函数指针回调 thunk，不是 IAT HeapAlloc/HeapCreate。0x480 参数在 0x7c9430 仅由 ff742408 push [esp+8] 转发，不在本体读取。Card A 声称的 11 个直接调用者被主会话逐字节重同步扫描否证，实测 54 个，旧口径在不可解码字节处静默截断。
- 游戏代码问题二：0xb78a80 表是否有来自全局计数的静态上界与扩容路径。区分观察是操作数含 [0xb78b80] 的 cmp、守卫跳转与对该全局的 WRITE。结论 H1 核心成立：0x7d95c3 cmp eax,[0xb78b80] 配 0x7d95c9 jae 0x7d95ea；0x7d94c9 cmp ecx,[0xb78b80] 配 0x7d94d0 jae 0x7d9527；三处计数写 0x7d318c mov [0xb78b80],0x20、0x7d3210 与 0x7d9475 add [0xb78b80],0x20。三处 0x480 请求分别为 0x7d316d/0x7d3201 立即 push 与 0x7d946a mov esi,0x480 后 push esi，均在后续 E8 重算至 0x7c9430。
- 证据：_r394/carda/result.json（任务 2297）、_r394/cardb/result.json（2298）、_r394/audit/result.json（2299）、_r394/lead/lead_recompute.json（主会话 54/54 PASS）与 lead_resync_scan.json。主会话独立重算确认 1,394,300 指令、54 调用者、38/21 操作数引用；审计 B4 数字采纳，Card B 关于 0x7d94c4 控制串误抄的指控被文件字节否证。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX。
''',
    'LED': '''
## §1728（2026-12-06，R394）
- 静态主攻：0x7c9430 到 0x7c9442 到 0x7d06e8 的直接静态调用边由重算 E8 位移与逐字节解码确认，末端为 [0xb782c8] 全局函数指针的 call eax 回调 thunk，非具名堆导入；0xb78b80 计数以 cmp 与 jae 守卫 0xb78a80 表访问，存在 1 处 mov 与 2 处 add 的静态写回。
- 主会话 _r394/lead/lead_recompute.json 54/54 PASS，另 _r394/lead/lead_resync_scan.json 独立复算 1,394,300 指令、54 个 0x7c9430 直接调用者、38/21 操作数引用。Card A 的 11 调用者与 Card B 的 1,125,407 指令数均因 disasm_lite 在坏字节处截断而低估；Card B 的控制串误抄指控与实测字节矛盾。任务 2297/2298/2299 均无 OVERTIME，数字先实测后填。
''',
    'LOCK': '''
## AAI · R17 第 394 轮（2026-12-06）· 0x7c9430 间接回调链与 0xb78b80 上界写回实证

- 任务 2297(Card A，HY4-free 请求80/harness6轮/自报4，无OVERTIME)：H1 核心确认。0x7c9430 e803000000 call 0x7c9442，0x7c9442 e882720000 call 0x7d06e8，0x7d06e8 mov eax,[0xb782c8]/call eax 为全局回调 thunk 而非 IAT 分配 API；其 11 调用者子项被主会话重同步扫描否证(实测54)。
- 任务 2298(Card B，HY4-free 请求80/harness18轮/自报13，无OVERTIME)：H1 核心确认。0x7d95c3/0x7d94c9 两处 cmp [0xb78b80] 配 jae 守卫；0x7d318c/0x7d3210/0x7d9475 三处计数 WRITE；其 1,125,407 指令数与 0x7d94c4 控制串误抄指控均被否证。
- 任务 2299(Audit，HY4-free 请求65/harness16轮/自报15，无OVERTIME)：A1/A2/A3/B2/B3/B5 CONFIRMED，A4/B1/B4 QUALIFIED；主会话按 skipdata 逐字节重同步复算确认 1,394,300 指令、54 调用者、38/21 引用，采纳 B4 并否证 Card B 误抄指控。
- 主会话 _r394/lead/lead_recompute.json 54/54 PASS、lead_resync_scan.json 独立复算一致。看板 251 行无需归档，追加后 255 行；五项 CR OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
    'BOARD': '''
## R394（2026-12-06）

- 静态主攻两项并 HY4 审计+主会话复算：任务 2297(Card A，HY4-free 请求80/实际6轮/自报4，无OVERTIME)判 H1 核心，0x7c9430 到 0x7c9442 到 0x7d06e8 的直接边成立，末端 mov eax,[0xb782c8]/call eax 是全局回调 thunk 而非具名分配 API；11 调用者子项被否证(实测54)。
- 任务 2298(Card B，HY4-free 请求80/实际18轮/自报13，无OVERTIME)判 H1 核心，0xb78b80 计数比较加 jae 守卫 0xb78a80 表访问，三处计数写回 0x7d318c/0x7d3210/0x7d9475；扫描数与控制串误抄指控均被否证。
- 任务 2299(Audit，HY4-free 请求65/实际16轮/自报15，无OVERTIME)：A1/A2/A3/B2/B3/B5 CONFIRMED，A4/B1/B4 QUALIFIED；主会话重同步扫描 1,394,300 指令/54 调用者/38+21 引用复算一致，54/54 PASS。看板 251 行无需归档，追加后 255 行；CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。
''',
}

log = []
for tag, path, expected_cr in FILES:
    old = open(path, 'rb').read()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == expected_cr, (tag, old_cr, expected_cr)
    bak = f'{BASE}/{stamp}_{tag}_R394.bak'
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

out = ROOT + '/_r394/lead/four_piece_writes.json'
json.dump({'stamp': stamp, 'writes': log}, open(out, 'w'), indent=2, ensure_ascii=False)
print(json.dumps(log, indent=2, ensure_ascii=False))
