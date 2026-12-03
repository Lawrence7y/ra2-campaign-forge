#!/usr/bin/env python3
"""R295 round9 four-piece append with wx backup + sha/CR assertions + readback."""
import hashlib, os

ROOT = '/home/t628/projects/ra2-campaign-forge'
BAK = os.path.join(ROOT, 'R17_LEAD_BASELINE')
FILES = {
    'R14': os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'),
    'LEDGER': os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
    'LOCK': os.path.join(ROOT, 'lead/LEAD_LOCK'),
    'BOARD': os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md'),
}
EXPECT = {'R14': 1081, 'LEDGER': 337, 'LOCK': 137, 'BOARD': 0}

SECTIONS = {
'R14': """

## 2.455 R295 round9 static: vt-write family split and consumer-map method check

- Question: do the 10 callers of 0x528c00 whose enclosing functions write 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54 belong to the 0x5c1470 initializer family, and can the 0x7b5440 consumer map be reproduced by push-count alone. Discriminators: full caller-to-function mapping with vt-write operands, and comparison of push-count against ESP-increment simulation.
- Lead recompute: 67 direct E8 callers; nine share enclosing function 0x5cf8e0 (0x5cf94e/0x5cf967/0x5cf987) and one caller sits in 0x76c393 (0x76c3c1 writes 0x7eea54 to [ebp]). None of 0x5c1470, 0x5d5b60, 0x5c5a30 writes any of the four vt values. FAMILY_VERDICT=H2, distinct family, byte-exact sites and controls PASS.
- Last esi writes: 0x5d7655 8b74246c mov esi,[esp+0x6c] at the 0x5d76a9 caller; 0x4f1fcf 8b742424 mov esi,[esp+0x24] at 0x4f1fe1. Distinct operands but same memory-displacement class, so group-level H2 is not advanced. 0x528c00 has three 0x7b5440 calls at 0x528c13/23/35 and ret c21000 at 0x528dbd. Push-count map is wrong; ESP-increment map arg3/arg2/arg1 stands. The 0x526d90 negative-control premise is false: 0x526da0 e89be62800 calls 0x7b5440.
- Free #1448 16 turns no OVERTIME, #1449 18 turns no OVERTIME, audit #1450 25 turns no OVERTIME AUDIT_VERDICT=PARTIAL P1..P6 PASS P7..P8 FAIL. Audit script lead rerun byte-identical sha cd07823574d984d8e20b87345989fe9a4ed14bffc50b0df0d9498df8705ca8e8. Evidence _r295/round9/EVIDENCE_R295_ROUND9.md.
""",
'LEDGER': """

## §1505 R295 round9: vt family split and push-count refutation

- Free #1448 16 turns and #1449 18 turns (hy4flash-free, no OVERTIME) plus DeepSeek audit #1450 25 turns no OVERTIME, PARTIAL P1..P6 PASS P7..P8 FAIL. Rule D lead rerun byte-identical.
- The 67 direct E8 callers of 0x528c00 include 10 whose enclosing functions write 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54; nine in 0x5cf8e0 and one in 0x76c393. The 0x5c1470/0x5d5b60/0x5c5a30 path writes none of these values: distinct object family H2. Four vt-write sites are byte-exact and the fake-vt negative control is clean.
- Card B control gate correctly withheld a verdict: 0x526d90 does call 0x7b5440 at 0x526da0, and push-count alone mis-maps the three consumer calls because it ignores sub esp,0x418 and push edi at 0x528c12. ESP-increment simulation keeps 0x528c13:arg3 0x528c23:arg2 0x528c35:arg1. Evidence _r295/round9/EVIDENCE_R295_ROUND9.md.
""",
'LOCK': """
TT · R295 第九轮静态收口. 0x528c00 的 67 个 E8 caller 中 10 个的封闭函数写 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54：九个同属 0x5cf8e0，一个在 0x76c393（0x76c3c1 写 [ebp]）；0x5c1470/0x5d5b60/0x5c5a30 均不写这四个 vt 值，FAMILY_VERDICT=H2 第二家族成立。四处 vt 写字节逐条精确，伪值 0x7eeb00 零命中。esi 末写 0x5d7655 [esp+0x6c] 对 0x4f1fcf [esp+0x24]，操作数不同但同类，组级 H2 不推进。0x528c00 内三处 0x7b5440 调用 0x528c13/23/35 与 ret c21000 @0x528dbd 实测；push 计数法错，ESP 增量帧模拟 arg3/arg2/arg1 保持。0x526d90 负控前提为假：0x526da0 e89be62800 确有 call 0x7b5440。free #1448 16轮/#1449 18轮无 OVERTIME，audit #1450 25轮无 OVERTIME PARTIAL P1..P6 PASS P7..P8 FAIL，主会话复算与审计脚本字节一致。门禁与 FACT_INDEX 不动，运行期身份留 win-main。证据 _r295/round9/EVIDENCE_R295_ROUND9.md。
""",
'BOARD': """

## R295-round9（2026-12-03）· 静态本体：vt 写族分化与消费映射方法证伪

- 待答问题：0x528c00 的 10 个写 0x7eeb54/0x7eeb34/0x7eeb14/0x7eea54 的 caller 是否与 0x5c1470 初始化器同族；0x7b5440 三次消费映射能否用 push 计数独立复现。
- 主会话复算：67 个 E8 caller；九个封闭函数 0x5cf8e0（0x5cf94e/0x5cf967/0x5cf987）加一个 0x76c393（0x76c3c1 写 0x7eea54 到 [ebp]）。0x5c1470/0x5d5b60/0x5c5a30 均不写四值，FAMILY_VERDICT=H2；四处 vt 写字节精确，伪值 0x7eeb00 零命中。
- esi 末写 0x5d7655 8b74246c [esp+0x6c] 与 0x4f1fcf 8b742424 [esp+0x24]，操作数不同但同为内存位移类，组级 H2 不推进。0x528c00 有三处 0x7b5440 调用 0x528c13/23/35、末 ret c21000 @0x528dbd。push 计数法漏算 sub esp,0x418 与 0x528c12 push edi，映射错；ESP 增量模拟 arg3/arg2/arg1 保持。S1071 卡面负控前提为假：0x526da0 e89be62800 确有 call 0x7b5440，卡 B 正确抑制判定。
- free #1448 16轮194秒/#1449 18轮149秒无 OVERTIME；audit #1450 25轮460秒无 OVERTIME PARTIAL P1..P6 PASS P7..P8 FAIL，主会话审计脚本复算字节一致（sha cd0782357...）。门禁与 FACT_INDEX 不动；未启动游戏、无孤儿。证据 _r295/round9/EVIDENCE_R295_ROUND9.md。
""",
}

def sha(b):
    return hashlib.sha256(b).hexdigest()

for key, path in FILES.items():
    old = open(path, 'rb').read()
    old_sha = sha(old)
    cr = old.count(b'\r')
    assert cr == EXPECT[key], f'{key} unexpected CR {cr}'
    tag = old_sha[:12]
    bak = os.path.join(BAK, f'{os.path.basename(path)}.r295round9.{tag}.bak')
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(old)
    assert sha(open(bak, 'rb').read()) == old_sha, f'backup mismatch {key}'
    section = SECTIONS[key].encode('utf-8')
    if key == 'BOARD':
        assert b'\r' not in section
    new = old + section
    with open(path, 'wb') as f:
        f.write(new)
    rb = open(path, 'rb').read()
    assert sha(rb) == sha(new), f'readback mismatch {key}'
    ncr = rb.count(b'\r')
    assert ncr == cr, f'CR changed {key}: {cr} -> {ncr}'
    lines = rb.count(b'\n')
    if key == 'BOARD':
        assert lines <= 300, f'board lines {lines}'
    print(f'{key} OK old_sha={old_sha} new_sha={sha(rb)} CR={ncr} lines={lines} bak={bak}')
print('FOUR_PIECE_APPEND_DONE')
