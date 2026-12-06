#!/usr/bin/env python3
"""R390 four-piece append with wx backup, sha/CR assertions, atomic write, readback."""
import hashlib, json, os, time
from pathlib import Path

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
D = ROOT / 'lead/next_re_20261117_r14'
BK = D / 'R17_LEAD_BASELINE'
BK.mkdir(parents=True, exist_ok=True)
stamp = time.strftime('%Y%m%dT%H%M%S')

R14_SUMMARY = (
"## 2.677\n\n"
"R390 静态主攻两项并主会话复算收口：任务 2282(S390-R390-A，HY4-free 80申请/harness16轮/自报7，无OVERTIME)判 H2："
"沿 R389 的 11 个 rel32 调用者中的两处，逐指令有界 256 字节 decode 证 0x7d9679→0x7d94c4 与 0x7d94ad→0x7d96a8 为分离调用者。"
"0x7d9679 的 call 字节 e846feffff(disp -442)，紧邻 pre-call 为 ff7508(push [ebp+8]) + 56(push esi)，"
"0x7d9600 处 ret c3 终止其所在函数，callee 0x7d94c4 不在调用者窗口；"
"0x7d94ad 的 call 字节 e8f6010000(disp +502)，pre-call 为 8b11(mov edx,[ecx]) + 8bfb(mov edi,ebx) + 57(push edi)，"
"0x7d94c3 处 ret c3 精确位于 caller 与 callee 之间；两族无共享栈帧(shared_frame=false)。"
"任务 2283(S390-R390-B，HY4-free 80申请/harness7轮/自报6，无OVERTIME)判 H2：0x87c2a4 全文件 raw dword 计数恰好 4，"
".text 64KB 分块 disasm_lite 全扫得 4 个指令命中 0x7d5f06/0x7d5f77/0x7d94f1/0x7d9574，detail 全分类为 READ(cmp dword ptr [0x87c2a4],1)，零静态 WRITE；"
"并独立复现地址口径：R389 记的 raw dword 命中地址(0x7d5f08/0x7d5f79/0x7d94f3/0x7d9576)是指令起点 +2 的位移字段地址。"
"主会话 _r390/lead/lead_recompute.json 24/24 PASS、_r390/lead/audit_subagents.json 30/30 PASS，"
"复算两处 rel32 位移重算、四处 bytes16 正控、4 处 raw 计数、零 WRITE、正负控、符号表与子代理逐字段交叉；"
"未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
)

LEDGER_SUMMARY = (
"## §1724\n\n"
"R390 业务未取得项推进：gamemd.exe 静态主攻确认 0x7d9679→0x7d94c4 与 0x7d94ad→0x7d96a8 为分离调用者(H2)，"
"各自 pre-call 参数装配独立且中间存在 ret c3，无共享栈帧；0x87c2a4 四处 raw 命中全为 READ、零静态 WRITE(H2)，"
"raw 命中地址与指令起点相差 2 字节的口径已显式记录。证据落 _r390/carda、_r390/cardb、"
"_r390/lead/lead_recompute.json(24/24 PASS) 与 _r390/lead/audit_subagents.json(30/30 PASS)。"
"FACT_INDEX 未改动：这些新事实仍待按既有项补强或新事实项流程走版本目录+指针+门禁重钉，所有数字先实测。"
"门禁次优先项(C11 十二永不 FAIL id 来历、C7 三死分支自然真实行、C20 realpath 一致性、F23/F35 裁定)本轮未投入；"
"coverage.tsv/function_atlas.tsv 不可读时 F23 五数与 F35 分母禁止预估回填，86.19% 原值不动。\n"
)

LOCK_SUMMARY = (
"## AAE · R17 第 390 轮（2026-12-06）· 两处 rel32 调用者分离与 0x87c2a4 零静态 WRITE\n\n"
"- 任务 2282(Card A，HY4-free 80申请/harness16轮/自报7，无OVERTIME)：H2。"
"0x7d9679 call e846feffff → 0x7d94c4，pre-call ff7508+56，ret 0x7d9600；"
"0x7d94ad call e8f6010000 → 0x7d96a8，pre-call 8b11+8bfb+57，ret 0x7d94c3 精确位于 caller 与 callee 之间；无共享栈帧。\n"
"- 任务 2283(Card B，HY4-free 80申请/harness7轮/自报6，无OVERTIME)：H2。"
"0x87c2a4 全文件 4 处 raw dword，全 .text 分块扫描 4 个指令命中(0x7d5f06/0x7d5f77/0x7d94f1/0x7d9574)，"
"detail 全判 READ(cmp [0x87c2a4],1)，零静态 WRITE；raw 命中地址=指令起点+2 口径两方一致。\n"
"- 主会话 _r390/lead/lead_recompute.json 24/24 PASS、_r390/lead/audit_subagents.json 30/30 PASS；"
"看板 257 行无需归档追加后 262 行；五项 CR OK(1081/137/337/0/2952)；"
"未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
)

BOARD_SUMMARY = (
"## R390（2026-12-06）\n\n"
"- 静态主攻两项并复算：任务 2282(Card A，HY4-free 请求80/实际16轮/自报7，无OVERTIME)判 H2，"
"0x7d9679→0x7d94c4(e846feffff,-442) 与 0x7d94ad→0x7d96a8(e8f6010000,+502) 为分离调用者，"
"pre-call 参数装配各自独立，ret 0x7d94c3 精确位于 caller/callee 之间，无共享栈帧。\n"
"- 任务 2283(Card B，HY4-free 请求80/实际7轮/自报6，无OVERTIME)判 H2，"
"0x87c2a4 全文件 4 处 raw dword，全 .text 分块扫描 4 个指令命中全为 READ(cmp [0x87c2a4],1)，零静态 WRITE；"
"raw 命中地址=指令起点+2 口径两方一致。\n"
"- 主会话 _r390/lead/lead_recompute.json 24/24 PASS、_r390/lead/audit_subagents.json 30/30 PASS；"
"看板 257 行无需归档追加后 262 行；五项 CR 全 OK(1081/137/337/0/2952)；"
"未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n"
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
    # wx exclusive backup
    bkp = BK / f'{path.name}.r390.{stamp}.{old_sha[:12]}.wx.bak'
    with open(bkp, 'xb') as f:
        f.write(old)
    assert bkp.read_bytes() == old, bkp
    # one-shot write
    sep = prefix.encode('utf-8') if prefix else b''
    new = old + sep + addition.encode('utf-8')
    path.write_bytes(new)
    # readback
    rb = path.read_bytes()
    assert rb == new, path
    assert rb.count(b'\r') == exp_cr, (path, rb.count(b'\r'))
    audit.append(dict(file=str(path.relative_to(ROOT)), old_cr=old_cr, new_cr=rb.count(b'\r'),
                      old_sha=old_sha, backup=str(bkp.relative_to(ROOT)),
                      old_bytes=len(old), new_bytes=len(rb), new_lines=rb.count(b'\n')))
    print(f'WRITE OK {path.relative_to(ROOT)} CR {old_cr}->{rb.count(bytes([13]))} lines {rb.count(bytes([10]))}')

out=ROOT/'_r390/lead/write_audit.json'
out.write_text(json.dumps(audit,indent=2,ensure_ascii=False))
print('WRITE AUDIT ->',out)
