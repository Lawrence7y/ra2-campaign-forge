#!/usr/bin/env python3
# R295 round18 four-piece append with wx backups and sha/CR assertions.
import datetime, hashlib, os, sys
ROOT = '/home/t628/projects/ra2-campaign-forge'
BK = os.path.join(ROOT, 'R17_LEAD_BASELINE')
RD = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
FILES = {
    'common': os.path.join(RD, 'R14_COMMON.md'),
    'ledger': os.path.join(ROOT, 'lead', 'GOAL_THREE_TARGETS_20261018.md'),
    'lock': os.path.join(ROOT, 'lead', 'LEAD_LOCK'),
    'board': os.path.join(RD, 'STATUS_BOARD.md'),
    'archive': os.path.join(RD, 'BOARD_ARCHIVE.md'),
}
EXPECT_SHA = {
    'common': '96393a7b0f525d74718d67ee53ffc1d23ba56a6eb2fe09cebf99fccff4ca150a',
    'ledger': None,
    'lock': None,
    'board': None,
    'archive': None,
}
EXPECT_CR = {'common': 1081, 'ledger': 337, 'lock': 137, 'board': 0, 'archive': 2952}

def rb(p): return open(p, 'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r\n')
def backup(key):
    b = rb(FILES[key])
    if EXPECT_SHA[key] is not None:
        assert sha(b) == EXPECT_SHA[key], (key, 'sha mismatch')
    assert cr(b) == EXPECT_CR[key], (key, 'CR mismatch', cr(b))
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    bp = os.path.join(BK, 'r295round18_%s_%s.bak' % (key, stamp))
    fd = os.open(bp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f: f.write(b)
    print('BACKUP', key, bp, len(b), sha(b)[:16])
    return b

def write_once(key, data, expect_cr=None):
    assert expect_cr is None or cr(data) == expect_cr, (key, 'new CR', cr(data))
    fd = os.open(FILES[key], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, 'wb') as f: f.write(data)
    got = rb(FILES[key])
    assert got == data, (key, 'readback mismatch')
    print('WRITE', key, len(got), sha(got)[:16], 'CR', cr(got), 'LF', got.count(b'\n'))

COMMON_ADD = '''## 2.464 R295 round18 static: all-slot stack-slot dispatch chains and C16 floor re-pin simulation

Question A: among the 121 distinct slot values of the strict 23 COL vtables, does a same-function three-instruction stack-slot provenance chain exist. Free exec #1485 hy4flash-free reported H1 with one chain at 0x5d001c from store 0x5cf987 c7450014eb7e00, load 0x5d0012 8b5500 and call 0x5d001c ff5208 against table 0x7eeb14 slot 2. DeepSeek audit #1487 found the store uses ebp as mov ebp,ecx at 0x5cf8e6 plus add ebp,0x54 at 0x5cf93e, an object member not a stack frame, with no mov ebp,esp in the window. Lead rule-D recompute verified the audit from raw corpus: among 80 immediate table-base stores the base histogram is esi 70, edi 5, ecx 2, ebp 2, ebx 1, esp 0, and both ebp stores have zero frame establishments in their windows. Corrected CHAIN_VERDICT=H2 with zero qualified chains. The audit also found a window-start regression at 0x5cf8d4. Question B: can a deliberate re-pin of C16 floors clear the gate. Free exec #1486 hy4flash-free confirmed baseline check_disc exit 1 with two FAIL groups, C16 sections 348 and 350 and C16b 48 unpinned ids 416..463. A simulated re-pin to measured body bytes with new floor-table sha256 855db998d42e03ac gives exit 0 with zero FAIL and only two C16-owned NOTE lines changed; FREEZE_SHA256 and GATE_VER remain byte-identical. Positive control restoring floor 348 to 13708 gives exit 1 with C16 hollowed FAIL, negative control reproduces both baseline FAILs. DeepSeek audit #1487 confirmed all B mechanical claims but noted the shrinkages came from deleted newline escapes and two edited byte-level claims, which is a lead adjudication item not an arithmetic error; its prose said three FAIL groups where the gate prints two. Lead recompute 24 PASS 0 FAIL before audit, plus decisive frame-pointer correction afterward. Free exec #1485 delivered 15/15 checks and 6769/6769 cited-byte self-check; #1486 delivered simulated exit 0 and 48/48 measured sizes. Audit #1487 ran 46 turns 851 seconds with OVERTIME 14.18 minutes versus 8 budget and produced AUDIT.md with PARTIAL verdict, which is adopted only for the frame-pointer correction and the shrinkage caveat. No live gate, invariant or FACT_INDEX edit. Evidence _r295/round18/EVIDENCE_R295_ROUND18.md.

'''
LEDGER_ADD = '''## §1514 R295 round18：全槽值栈槽派发链订正与 C16 重钉模拟

问题 A：严格 23 张 COL 表的 121 个不同槽值是否存在同函数三段栈槽 provenance 派发链。free #1485 hy4flash-free 报 H1，给出 0x5d001c 一处链：0x5cf987 c7450014eb7e00 写 [ebp]=0x7eeb14、0x5d0012 8b5500 载入 edx、0x5d001c ff5208 call [edx+8]，槽 2 值 0x5d0ec0。DeepSeek 审计 #1487 指出该 ebp 在 0x5cf8e6 由 mov ebp,ecx 建立并在 0x5cf93e 加 0x54，是对象成员而非栈帧。主会话独立复算确认 80 条表基址立即数写的基寄存器直方图 esi 70、edi 5、ecx 2、ebp 2、ebx 1、esp 0，两条 ebp 写在各自 ret 窗口内均无 mov ebp,esp 或 lea ebp,[esp..]，故合格链 0，订正 CHAIN_VERDICT=H2；审计另指出窗口起点落在 0x5cf8d4 的 ret 4 指令内部。问题 B：C16 重钉是否可使门禁转绿。free #1486 hy4flash-free 实测基线 exit 1、两组 FAIL（C16 348/350 与 C16b 未钉 416..463 共 48 节），按实测字节重钉后新 floor 表 sha256 855db998d42e03ac，模拟 gate exit 0、FAIL 0、NOTE 仅两条 C16 项变化，FREEZE_SHA256 与 GATE_VER 逐字不变；正控恢复 348 旧 floor 后 exit 1，负控重跑原 gate 复现两组 FAIL。审计确认 B 的全部机械结论，但指出缩水源自删除字面换行转义且两处改动了字节级 claim，属裁定事项；其行文把两组 FAIL 写成三组。主会话复算 24/0，审计后追加帧指针订正。free #1485 15/15 检查与 6769/6769 字节自检，#1486 模拟 exit 0 与 48/48 尺寸；审计 #1487 46轮851秒带 OVERTIME 14.18 分，仅采信帧指针订正与缩水成因注记。未改实时门禁、不变量或 FACT_INDEX。证据 _r295/round18/EVIDENCE_R295_ROUND18.md。

'''
LOCK_ADD = '''ZZB · R295 第十八轮静态收口. 全 121 槽值栈槽派发链判据：free #1485 报 0x5d001c 一处 H1 链，DeepSeek 审计 #1487 与主会话复算一致判定为假阳性，因为 0x5cf987 的 [ebp] 在 0x5cf8e6 由 mov ebp,ecx 建立并在 0x5cf93e 加 0x54，属对象成员；80 条表基址立即数写中 esp 0、ebp 2 且二均无帧建立，订正 CHAIN_VERDICT=H2、合格链 0，窗口起点 0x5cf8d5 落在 0x5cf8d4 ret 4 指令内。门禁 C16/C16b 重钉模拟：基线 exit 1 两组 FAIL，按实测字节重钉 348=13706、350=12664 及 416..463 共 48 节后新 floor 表 sha256 855db998d42e03ac，模拟 exit 0、FAIL 0、仅两条 C16 NOTE 变化，FREEZE_SHA256 与 GATE_VER 不变；正控恢复 348 旧 floor 得 exit 1，负控复现基线。审计确认机械结论但指出缩水由删除换行转义造成且两处改了字节级 claim，属裁定项。free #1485/#1486 交付，audit #1487 46轮851秒带 OVERTIME，主会话复算 24/0 加帧指针订正。证据 _r295/round18/EVIDENCE_R295_ROUND18.md。门禁与 FACT_INDEX 未改，运行期身份留 win-main。

'''
BOARD_ADD = '''## R295-round18（2026-12-03）· 全槽值栈槽派发链订正 + C16 重钉模拟

- 待答问题：121 个严格 COL 槽值是否有同函数三段栈槽 provenance 派发链；C16/C16b 两组 FAIL 能否用实测字节重钉机械消除。
- free #1485 hy4flash-free 报 H1 一处链 0x5d001c；audit #1487 指出 ebp 是 this+0x54 而非栈帧，主会话复算确认 80 条表基址写中 esp=0、ebp=2 且帧建立 0，订正 CHAIN_VERDICT=H2、合格链 0；窗口起点落在 ret 4 内部。
- free #1486 hy4flash-free 实测基线 exit 1 两组 FAIL（348/350、C16b 48 节），按实测字节重钉新 floor sha256 855db998d42e03ac，模拟 exit 0、FAIL 0、仅两条 C16 NOTE 变化，FREEZE/GATE_VER 不变；正控恢复旧 floor 得 exit 1，负控复现基线。审计确认机械结论，指出缩水源于删换行转义且两处改字节级 claim，待裁定。
- audit #1487 46轮851秒带 OVERTIME 14.18 分，写 AUDIT.md PARTIAL；主会话复算 24/0 后追加帧指针订正；无实时门禁/不变量/FACT_INDEX 改动，无游戏启动、无整段 detail、无孤儿。证据 _r295/round18/EVIDENCE_R295_ROUND18.md。
- 下轮待办：静态沿已排除的栈槽派发转向寄存器 provenance 与跨函数数据流候选；门禁裁定 348/350 两处字节级 claim 改动是否接受并正式重钉 C16_FLOORS（含 48 节），C10 GATE_VER 现态、C11 十二永不 FAIL id；台账 F24/F29 精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估；运行期值留 win-main，禁止元审计待办。
'''

print('=== BACKUPS ===')
old = {k: backup(k) for k in FILES}
print('=== BOARD ARCHIVE (261 lines >= 260) ===')
b = old['board'].decode('utf-8')
lines = b.split('\n')
assert len(lines)-1 == 261, len(lines)-1
# first two segments are lines 1..13 (segments start at 1, 6, 14)
seg = lines[:13]
rest = lines[13:]
arch = old['archive'].decode('utf-8')
assert cr(old['archive']) == 2952
newarch = arch + '\n'.join(seg) + '\n'
assert cr(newarch.encode()) == 2952
write_once('archive', newarch.encode('utf-8'), 2952)
newboard = '\n'.join(rest)
assert newboard.startswith('## R293BI/BJ')
print('ARCHIVED_LINES', len(seg), 'BOARD_AFTER_ARCH', newboard.count('\n'))
print('=== FOUR PIECE APPEND ===')
write_once('common', old['common'] + COMMON_ADD.encode('utf-8'), 1081)
write_once('ledger', old['ledger'] + LEDGER_ADD.encode('utf-8'), 337)
write_once('lock', old['lock'] + LOCK_ADD.encode('utf-8'), 137)
final_board = newboard + BOARD_ADD
bl = final_board.encode('utf-8')
assert cr(bl) == 0
assert bl.count(b'\n') <= 300, bl.count(b'\n')
write_once('board', bl, 0)
print('BOARD_LINES_FINAL', bl.count(b'\n'))
print('=== FINAL VERIFY ===')
for k in FILES:
    v = rb(FILES[k])
    print(k, len(v), sha(v)[:16], 'CR', cr(v), 'LF', v.count(b'\n'))
