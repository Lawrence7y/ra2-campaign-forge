#!/usr/bin/env python3
# R293V four-piece append. wx backup and sha/CR/LF assertions already done by caller.
import hashlib, pathlib, sys

BASE = pathlib.Path('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14')
BAK = BASE / 'R17_LEAD_BASELINE'

TARGETS = [
    ('R14_COMMON.md', BASE/'R14_COMMON.md', 1081, 20510, 1,
     '\n## 2.396\n\n'
     'R293V: [0xabed10] 证为拥有指针，指向按 [0x89c2dc]^2*0x50 重建的一维扁平缓冲，8 处加载后入栈调用 0x7c8b3d 释放并置零；0x42ac70 的 dim^2*4 是独立路径。0x5f1960 六调用者宿主 RTTI 为 NullModemClass/ConnManClass，与 R293F VectorClass 宿主不相交，宿主内 +0x38 零写入、构造器 0x5f15fa 仅清零，pointee 类静态不可判。free 卡 1213/1214 实跑 16/35 轮无 OVERTIME；deepseek 审计 1215 实跑 37 轮 OVERTIME，78 PASS，6 CONFIRMED/1 PARTIAL，主会话复算 37 PASS/0 FAIL；入口订正 0x5f0180 为真实 prologue，0x5f0170 为 switch 表。证据 _r293/r293v/EVIDENCE_R293V.md。\n'),
    ('STATUS_BOARD.md', BASE/'STATUS_BOARD.md', 0, 254, 1,
     '## R293V (2026-12-02)\n\n'
     '- 静态本体主攻：全局 [0xabed10] 拥有指针与 dim^2*0x50 分配链定案；0x5f1960 调用者宿主类属 NullModemClass/ConnManClass 排除 ConvertClass 路径，pointee 静态未决。free 卡 1213/1214（16/35 轮），审计 1215（37 轮 OVERTIME，78 PASS，6 CONFIRMED/1 PARTIAL），主会话复算 37 PASS/0 FAIL；入口订正 0x5f0180。证据 _r293/r293v/EVIDENCE_R293V.md。\n'),
    ('LEAD_LOCK', BASE/'../LEAD_LOCK', 137, 12484, 1,
     '\n=== R293V (R293 轮，VV) ===\n'
     '**A 两问两判据.** 问一 [0xabed10]/[0x89c2dc] 语义，判据为分配尺寸 dim^2*0x50 或 dim^2*4 与释放链；问二 0x5f1960 调用者宿主类属，判据为 this-vptr RTTI、宿主内 +0x38 写与首 80 E8 播种。结论：候选 B 双成立，全局为拥有指针扁平缓冲，宿主为网络/串口类。\n'
     '**B 实证.** 0x578e7b 读 dim→imul→lea*5→shl4→call 0x7c8e17 = dim^2*0x50；8 处 [0xabed10] 加载后传入 0x7c8b3d；六调用者宿主装 0x7eefdc NullModemClass/0x7ec1d4 ConnManClass，+0x38 写零，构造器 0x5f15ca xor ecx,ecx→0x5f15fa [eax+0x38]=ecx 清零；与 R293F 六 Vector 宿主不相交。\n'
     '**C 审计与订正.** task 1213/1214 hy4flash-free 16/35 轮无 OVERTIME，32/16 PASS；1215 deepseek 37 轮 OVERTIME，78 PASS，A1/A2/A3/B1/B2/B3 CONFIRMED、B4 PARTIAL；主会话 lead_recalc 37 PASS/0 FAIL。入口订正：0x5f0170 为 jmp [ecx*4+0x5f0170] switch 表数据，真实 prologue 0x5f0180；0x585d4e 是 call、0x585d53 是 add esi,0x50。\n'
     '**D 未取得.** 网格槽具名字段类型、+0x38 pointee 动态类型、0xa8ea70 运行期值须 win-main；门禁 C20/C7/C11、F23/F35 次优先。证据 _r293/r293v/EVIDENCE_R293V.md。\n\n'
     'VV short: R293V 全局 0xabed10 ownership chain closed, caller host classes pinned to NullModemClass/ConnManClass, pointee stays dynamic-only. Evidence _r293/r293v/EVIDENCE_R293V.md.\n'),
    ('GOAL_THREE_TARGETS_20261018.md', BASE/'../GOAL_THREE_TARGETS_20261018.md', 337, 52327, 0,
     '## §1449（R293V）\n'
     'R293V：[0xabed10] 定为拥有指针，指向按 dim^2*0x50 重建的一维扁平缓冲（8 处加载后调用 0x7c8b3d 释放并置零）；[0x89c2dc] 为维度，0x42ac70 的 dim^2*4 属独立路径。0x5f1960 六调用者宿主 RTTI 为 NullModemClass 0x7eefdc / ConnManClass 0x7ec1d4，非 ConvertClass 析构路径，宿主内 +0x38 零写入、构造器仅清零，与 R293F Vector 宿主不交集；pointee 具体类静态未决。free 卡 1213/1214 实跑 16/35 轮 32+16 PASS 无 OVERTIME；deepseek 审计 1215 实跑 37 轮 OVERTIME，78 PASS 6 CONFIRMED/1 PARTIAL；主会话 37 PASS/0 FAIL。入口订正：0x5f0170 为 switch 表数据，真实 prologue 0x5f0180。证据 _r293/r293v/EVIDENCE_R293V.md。\n'),
]

for name, p, exp_cr, exp_lf, cr_mode, text in TARGETS:
    old = p.read_bytes()
    assert old.count(b'\r') == exp_cr, (name, 'cr', old.count(b'\r'))
    assert old.count(b'\n') == exp_lf, (name, 'lf', old.count(b'\n'))
    # Append bytes exactly as encoded; for CR-preserving files text uses LF only.
    add = text.encode('utf-8')
    if cr_mode == 0:
        assert b'\r' not in add, (name, 'unexpected CR')
    with p.open('ab') as f:
        f.write(add)
    new = p.read_bytes()
    assert new.count(b'\r') == exp_cr, (name, 'post-cr', new.count(b'\r'))
    assert new.startswith(old), (name, 'prefix changed')
    print('APPEND %s +%d bytes CR=%d LF %d->%d sha=%s' % (
        name, len(add), new.count(b'\r'), exp_lf, new.count(b'\n'),
        hashlib.sha256(new).hexdigest()[:16]))

# final invariant check through re-tool is done by caller
print('FOUR_PIECE_OK')
