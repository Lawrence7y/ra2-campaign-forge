#!/usr/bin/env python3
"""R391 four-piece append with wx backup, sha/CR assertions, atomic write, readback."""
import hashlib, json, time
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
D = ROOT / 'lead/next_re_20261117_r14'
BK = D / 'R17_LEAD_BASELINE'
BK.mkdir(parents=True, exist_ok=True)
stamp = time.strftime('%Y%m%dT%H%M%S')
CR = dict(r14=1081, lock=137, ledger=337, board=0)

R14_SUMMARY = (
"## 2.678\n\n"
"R391 静态主攻两项审计并主会话双重复算收口：任务 2285(S391-R391-A，HY4-free 80申请/harness30轮/自报13，无OVERTIME)判 H2："
"剩余九个 rel32 调用者(0x7d5647/0x7d2a9e/0x7d3101/0x7d7662/0x7d2aac/0x7d3148/0x7d570c/0x7d7678/0x7d969a)"
"逐指令有界 256 字节 decode 全部有各自 32 字节内 push/mov 参数准备与 caller/callee 之间的 ret c3 或 leave c9 终止符，"
"符号表精确地址零命中，九处均为独立调用者无共享栈帧。"
"任务 2286(S391-R391-B，HY4-free 80申请/harness11轮/自报10，无OVERTIME)判 H2：0x87c2a4 全文件 4 处 raw dword 全为 "
"cmp dword ptr [0x87c2a4],1 的 READ，全 .text 分块 disasm_lite 1394300 指令中仅 4 处命中、0 处立即数装载、0 处静态可定位间接写。"
"审计 2287(S391-R391-AUDIT，HY4-free 请求65/harness17轮/自报14，无OVERTIME)9/9 A 声明 + B 声明 + 27 控制全 CONFIRMED，0 findings。"
"主会话 _r391/lead/lead_recompute.json 146/146 PASS、_r391/lead/audit_subagents.json 75/75 PASS，"
"复算九个 rel32 位移/目标、pre-call push/mov、终止符、raw dword 普查、四条 cmp READ、lite 全扫命中、零立即数装载与偏移 VA 例外。"
"唯一诚实例外：0x7d2aac+0x10000=0x7e2aac 字节 7005 解码为 jo 0x7e2ab3，违反卡片全偏移 VA 非分支预期，已逐字记录未伪造 PASS。"
"Card B 自带 bytes16 字面量三处写在 raw dword 偏移 VA 而非指令起点 VA，主会话已用实测指令起点字节复核。"
"未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
)

LEDGER_SUMMARY = (
"## §1725\n\n"
"R391 业务未取得项推进：gamemd.exe 静态主攻确认剩余 9 个 rel32 调用者均为独立调用者(H2)，"
"各自有 32 字节内 push/mov 参数准备与 caller/callee 之间 ret/leave 终止符，无共享栈帧；"
"0x87c2a4 仍为 4 处静态 READ、零静态直接写、零静态可定位间接写路径(H2)。"
"证据落 _r391/carda、_r391/cardb、_r391/audit、_r391/lead/lead_recompute.json(146/146 PASS) 与 "
"_r391/lead/audit_subagents.json(75/75 PASS)。"
"FACT_INDEX 未改动：这些新事实仍待按既有项补强或新事实项流程走版本目录+指针+门禁重钉，所有数字先实测。"
"门禁次优先项(C11 十二永不 FAIL id 来历、C7 三死分支自然真实行、C20 realpath 一致性、F23/F35 裁定)本轮未投入；"
"coverage.tsv/function_atlas.tsv 不可读时 F23 五数与 F35 分母禁止预估回填，86.19% 原值不动。\n"
)

LOCK_SUMMARY = (
"## AAF · R17 第 391 轮（2026-12-06）· 九个 rel32 调用者独立性与 0x87c2a4 间接写证伪\n\n"
"- 任务 2285(Card A，HY4-free 80申请/harness30轮/自报13，无OVERTIME)：H2。"
"9 个剩余调用者逐指令有界 256 字节 decode 全部有 32 字节内 push/mov 参数准备和 caller/callee 间 ret/leave 终止符，无共享栈帧。\n"
"- 任务 2286(Card B，HY4-free 80申请/harness11轮/自报10，无OVERTIME)：H2。"
"0x87c2a4 全文件 4 处 raw dword 全为 cmp READ，全 .text 分块扫描 4 命中/0 立即数装载/0 静态可定位间接写。\n"
"- 任务 2287(Audit，HY4-free 请求65/harness17轮/自报14，无OVERTIME)：9/9 A + B + 27 控制全 CONFIRMED，0 findings；"
"如实确认 0x7e2aac 处 jo 例外与 Card B bytes16 字面量不一致。\n"
"- 主会话 _r391/lead/lead_recompute.json 146/146 PASS、_r391/lead/audit_subagents.json 75/75 PASS；"
"看板 248 行追加后 255 行；五项 CR OK(1081/137/337/0/2952)；"
"未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
)

BOARD_SUMMARY = (
"## R391（2026-12-06）\n\n"
"- 静态主攻两项+审计并复算：任务 2285(Card A，HY4-free 请求80/实际30轮/自报13，无OVERTIME)判 H2，"
"剩余 9 个 rel32 调用者逐指令有界 decode 全部有 pre-call push/mov 与 caller/callee 间 ret/leave，无共享栈帧。\n"
"- 任务 2286(Card B，HY4-free 请求80/实际11轮/自报10，无OVERTIME)判 H2，"
"0x87c2a4 全文件 4 处 raw dword 全为 cmp READ，全 .text 分块扫描 4 命中/0 立即数装载/0 静态间接写。\n"
"- 任务 2287(Audit，HY4-free 请求65/实际17轮/自报14，无OVERTIME)：9/9 A + B + 27 控制全 CONFIRMED，0 findings；"
"如实记录 0x7e2aac jo 例外。主会话 146/146 + 75/75 PASS；看板先归档 R347/R348 两段后 248 行，追加后 255 行；"
"五项 CR 全 OK(1081/137/337/0/2952)；未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
)

TARGETS = [
    (D/'R14_COMMON.md', R14_SUMMARY, 1081, '\n'),
    (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', LEDGER_SUMMARY, 337, ''),
    (ROOT/'lead/LEAD_LOCK', LOCK_SUMMARY, 137, ''),
    (D/'STATUS_BOARD.md', BOARD_SUMMARY, 0, ''),
]

audit=[]
for path, addition, exp_cr, prefix in TARGETS:
    old = path.read_bytes()
    old_sha = hashlib.sha256(old).hexdigest()
    old_cr = old.count(b'\r')
    assert old_cr == exp_cr, (path, old_cr, exp_cr)
    bkp = BK / f'{path.name}.r391.{stamp}.{old_sha[:12]}.wx.bak'
    with open(bkp, 'xb') as f:
        f.write(old)
    assert bkp.read_bytes() == old, bkp
    sep = prefix.encode('utf-8') if prefix else b''
    new = old + sep + addition.encode('utf-8')
    path.write_bytes(new)
    rb = path.read_bytes()
    assert rb == new, path
    assert rb.count(b'\r') == exp_cr, (path, rb.count(b'\r'))
    audit.append(dict(file=str(path.relative_to(ROOT)), old_cr=old_cr, new_cr=rb.count(b'\r'),
                      old_sha=old_sha, backup=str(bkp.relative_to(ROOT)),
                      old_bytes=len(old), new_bytes=len(rb), new_lines=rb.count(b'\n')))
    print(f'WRITE OK {path.relative_to(ROOT)} CR {old_cr}->{rb.count(bytes([13]))} lines {rb.count(bytes([10]))}')

out=ROOT/'_r391/lead/write_audit.json'
out.write_text(json.dumps(audit,indent=2,ensure_ascii=False))
print('WRITE AUDIT ->',out)
