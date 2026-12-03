#!/usr/bin/env python3
"""R295 round8 four-piece append with wx backup + sha/CR assertions + readback."""
import hashlib, os, sys

ROOT = '/home/t628/projects/ra2-campaign-forge'
BAK = os.path.join(ROOT, 'R17_LEAD_BASELINE')
FILES = {
    'R14': os.path.join(ROOT, 'lead/next_re_20261117_r14/R14_COMMON.md'),
    'LEDGER': os.path.join(ROOT, 'lead/GOAL_THREE_TARGETS_20261018.md'),
    'LOCK': os.path.join(ROOT, 'lead/LEAD_LOCK'),
    'BOARD': os.path.join(ROOT, 'lead/next_re_20261117_r14/STATUS_BOARD.md'),
}
EXPECT = {'R14': (1081,), 'LEDGER': (337,), 'LOCK': (137,), 'BOARD': (0,)}

SECTIONS = {
'R14': """

## 2.454 R295 round8 static: 0x889f64 zero-fill sentinel and 0x528c00 caller provenance

- Question: is the 0x7b5440 NULL fallback dword at 0x889f64 a section string pointer, and is the 0x5d76a9 caller of 0x528c00 unique in its arg1 provenance. Discriminators: raw-size boundary plus loader zero-fill, and complete rel32 caller list with per-caller last-write windows.
- Lead 8/8 PASS. 0x889f64 is in .data virtual range but 48996 bytes past its raw end; the naive file offset lands in .rsrc. Effective load-time dword is 0x00000000 (BSS zero-fill), not a section VA or string pointer. Corpus refs: 695 = 631 pushes + 46 immediate-to-register + 18 bracketed; aligned raw dword occurrences 205.
- Direct E8 callers: 0x528c00 has 67, 0x526d90 has 3. 0x5d76a9 (e85215f5ff, push esi at 0x5d76a1) is not unique: 0x4f1fe1 also pushes esi but with esi last write [esp+0x24] versus [esp+0x6c]. 32 distinct provenance groups. ret 0x10 at 0x528dbd; three 0x7b5440 calls map arg3 at 0x528c13, arg2 at 0x528c23, arg1 at 0x528c35. Round7 arg1 claim stands.
- Free #1444 22 turns no OVERTIME, #1445 25 turns no OVERTIME, audit #1446 21 turns OVERTIME 0.77 min, P1..P8 8/8 PASS; lead rerun byte-identical and lead independent recompute 8/8. Evidence _r295/round8/EVIDENCE_R295_ROUND8.md.
""",
'LEDGER': """

## §1504 R295 round8: zero-fill fallback and second 0x528c00 caller

- Free #1444 22 turns and #1445 25 turns (hy4flash-free, no OVERTIME) delivered independent default-dword and caller-provenance evidence; DeepSeek audit #1446 21 turns OVERTIME 0.77 min, P1..P8 8/8 PASS. Lead rerun byte-identical, lead recompute 8/8 PASS.
- 0x889f64 is a virtual-only .data tail dword 48996 bytes past raw end, loader zero-filled to 0x00000000. It is not a string pointer. The 695 corpus refs classify as 631 pushes, 46 immediate-to-register, 18 bracketed.
- 0x528c00 has 67 direct E8 callers; 0x5d76a9 is not unique. A second caller 0x4f1fe1 pushes esi from [esp+0x24], distinct from [esp+0x6c] at 0x5d76a9. The callee calls 0x7b5440 three times with arg3, arg2, arg1 respectively; round7 arg1 claim is retained. Evidence _r295/round8/EVIDENCE_R295_ROUND8.md.
""",
'LOCK': """
ST · R295 第八轮静态收口. 0x889f64 落在 .data 虚拟尾、超 raw end 48996 字节，加载期零填充为 0x00000000，NULL 回落不是串指针；语料引用 695 条分 631 push/46 立即数送寄存器/18 方括号。0x528c00 有 67 个 E8 caller，0x5d76a9 非唯一：0x4f1fe1 亦 push esi 但来源 [esp+0x24] 对 [esp+0x6c]，共 32 组来源。ret 0x10 帧模拟确认 0x528c13/0x528c23/0x528c35 三次 0x7b5440 分别吃 arg3/arg2/arg1，round7 arg1 结论保留。free #1444 22轮/#1445 25轮均无 OVERTIME，audit #1446 21轮 OVERTIME 0.77 分、8/8 PASS，主会话复算 8/8 PASS。门禁 2 FAIL 现态不回填，FACT_INDEX 不动，运行期身份留 win-main。证据 _r295/round8/EVIDENCE_R295_ROUND8.md。
""",
'BOARD': """

## R295-round8（2026-12-03）· 静态本体：0x889f64 零填充与 0x528c00 第二调用点

- 待答问题：0x7b5440 的 NULL 回落 0x889f64 是否为节内串指针；0x5d76a9 是否为唯一可追 arg1 来源的 0x528c00 调用点。区分观察为 raw-size 边界与加载期零填充、完整 E8 rel32 caller 列表与各 caller 最后写源窗口。
- lead 8/8 PASS：0x889f64 在 .data 虚拟范围但超 raw end 48996 字节，朴素偏移落 .rsrc；有效 dword 0x00000000（BSS 零填充），非节内 VA、非串指针。语料引用 695 = 631 push + 46 立即数送寄存器 + 18 方括号；对齐 dword 出现 205 处。
- 0x528c00 有 67 个直接 E8 caller，0x526d90 有 3 个。0x5d76a9（e85215f5ff，0x5d76a1 push esi）非唯一：0x4f1fe1 亦 push esi，但 esi 最后写 [esp+0x24] 对 [esp+0x6c]，共 32 组来源。ret 0x10 帧模拟确认 0x528c13/0x528c23/0x528c35 三次 0x7b5440 分别吃 arg3/arg2/arg1，round7 arg1 结论保留；卡 B 摘要措辞精度缺陷经主会话复算订正。
- free #1444 22轮262秒/#1445 25轮326秒无 OVERTIME；audit #1446 21轮466秒 OVERTIME 0.77 分、P1..P8 8/8 PASS，主会话脚本复算字节一致、独立复算 8/8 PASS。门禁 2 FAIL 现态不回填，FACT_INDEX 不动；未启动游戏、无孤儿。证据 _r295/round8/EVIDENCE_R295_ROUND8.md。
""",
}

def sha(b): return hashlib.sha256(b).hexdigest()

for key, path in FILES.items():
    old = open(path, 'rb').read()
    old_sha = sha(old)
    cr = old.count(b'\r')
    assert cr == EXPECT[key][0], f'{key} unexpected CR {cr}'
    tag = old_sha[:12]
    bak = os.path.join(BAK, f'{os.path.basename(path)}.r295round8.{tag}.bak')
    # wx exclusive create; fail if exists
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
