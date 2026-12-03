#!/usr/bin/env python3
# R295 round19 four-piece append with wx backups, sha/CR assertions and readback.
import datetime, hashlib, os
ROOT = '/home/t628/projects/ra2-campaign-forge'
BK = os.path.join(ROOT, 'R17_LEAD_BASELINE')
RD = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
FILES = {
    'common': os.path.join(RD, 'R14_COMMON.md'),
    'ledger': os.path.join(ROOT, 'lead', 'GOAL_THREE_TARGETS_20261018.md'),
    'lock': os.path.join(ROOT, 'lead', 'LEAD_LOCK'),
    'board': os.path.join(RD, 'STATUS_BOARD.md'),
}
EXPECT_SHA = {
    'common': '600a7e85e9e3e3c2ec5948f8c3978cc4605bcb9634c8b089da2aec277083eb25',
    'ledger': '56231b10eb8b83930407f97428bb720c0f3ef03412d31c692fcf0b071ed124cd',
    'lock': 'c8f04b9063aff902908a475393fda7ed348f9e1357af03df9e786fe1539f0b1e',
    'board': 'e772d411e8c19b3da9a0e1d5bb847c7fb4d7193cec6815fedef241a3c7247831',
}
EXPECT_CR = {'common': 1081, 'ledger': 337, 'lock': 137, 'board': 0}

def rb(p): return open(p, 'rb').read()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')

def backup(key):
    b = rb(FILES[key])
    assert sha(b) == EXPECT_SHA[key], (key, 'sha mismatch', sha(b))
    assert cr(b) == EXPECT_CR[key], (key, 'CR mismatch', cr(b))
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    bp = os.path.join(BK, 'r295round19_%s_%s.bak' % (key, stamp))
    fd = os.open(bp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(b)
    print('BACKUP', key, bp, len(b), sha(b)[:16])
    return b

def write_once(key, data):
    assert cr(data) == EXPECT_CR[key], (key, 'new CR', cr(data))
    fd = os.open(FILES[key], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    got = rb(FILES[key])
    assert got == data, (key, 'readback mismatch')
    print('WRITE', key, len(got), sha(got)[:16], 'CR', cr(got), 'LF', got.count(b'\n'))

COMMON_ADD = '''## 2.465 R295 round19 static: table-base store ownership and C16 byte-claim adjudication

Question A: for the 80 immediate stores of a strict COL vtable base into a register-relative address, what owns each store and do the two non-frame ebp stores at 0x5cf987 and 0x76c3c1 belong to one shared constructor. Free exec #1489 hy4flash-free rebuilt 23 strict tables, 121 slot values and 80 stores with base histogram esi 70, edi 5, ecx 2, ebp 2, ebx 1; classification OTHER_REGISTER_BASE 76, THIS_MEMBER 4, STACK_FRAME 0, UNKNOWN 0. The two ebp stores are 0x5cf987 c7450014eb7e00 into table 0x7eeb14 DynamicVectorClass PAVMapSelection established by mov ebp,ecx plus add ebp,0x54, and 0x76c3c1 c7450054ea7e00 into table 0x7eea54 DynamicVectorClass PAVMSSfxEntry established by lea ebp,[esi+0x494]. OWNER_VERDICT DISTINCT_OBJECTS: different functions, tables, RTTI names and member offsets. Question B: do the two edited byte-string claims in sections 348 and 350 still match the binary. Free exec #1490 hy4flash-free found AUDIT_VERDICT MISQUOTED_BINARY: VA 0x81c320 still ends 0x0a 00 after Releasing percent-s and VA 0x840bdc pushed at 0x6be04b still ends 0x0a 00 after Main_Game, so the old quoted forms with trailing LF are correct and the current edited forms are wrong. Body sizes 348 13708 to 13706 and 350 12676 to 12664 are exactly one and six deleted escape pairs. Recommendation is to restore the deleted escape pairs rather than re-pin C16 floors to the shrunken sizes. DeepSeek audit #1491 21 turns 115 seconds no overtime delivered V1 through V12 all PASS and AUDIT_FINAL MISQUOTED_BINARY; it noted that RTTI short names normalize to raw MSVC names and that the shorthand this-derived count 74 is looser than the measured establishment counts. Lead rule-D recompute 25 PASS 0 FAIL independently verified 23 tables, 121 values, 80 stores, both ebp bytes and distinct raw RTTI names, no frame establishment of ebp from esp, both trailing-LF string byte sequences, section deltas and five restoration lines 19909 and 19983/19985/19987/19995 where baseline has LF and current file does not. Of the 70 esi stores, 66 have a direct mov esi,ecx establishment; the audit 74 is a loose shorthand and the card 4 is a strict classification label, recorded separately. No live gate, invariant or FACT_INDEX edit; no gamemd launch; no whole-text detail. Evidence _r295/round19/EVIDENCE_R295_ROUND19.md.

'''
LEDGER_ADD = '''## §1515 R295 round19：表基址写入的归属对象与 C16 字节级 claim 裁定

问题 A：gamemd.exe 中 80 条严格 COL 表基址立即数寄存器相对写各归属哪个对象，两处非帧 ebp 写 0x5cf987 与 0x76c3c1 是否同属一个构造器。free #1489 hy4flash-free 重建 23 表、121 槽值、80 条写，基寄存器直方图 esi 70、edi 5、ecx 2、ebp 2、ebx 1，分类 OTHER_REGISTER_BASE 76、THIS_MEMBER 4、STACK_FRAME 0、UNKNOWN 0。两处 ebp 写分别为 0x5cf987 c7450014eb7e00 写表 0x7eeb14 DynamicVectorClass PAVMapSelection，由 mov ebp,ecx 加 add ebp,0x54 建立；0x76c3c1 c7450054ea7e00 写表 0x7eea54 DynamicVectorClass PAVMSSfxEntry，由 lea ebp,[esi+0x494] 建立。OWNER_VERDICT DISTINCT_OBJECTS：函数、表、RTTI 名与成员偏移均不同。问题 B：章节 348/350 两处被编辑的字节串断言是否仍与二进制相符。free #1490 hy4flash-free 裁定 AUDIT_VERDICT MISQUOTED_BINARY：VA 0x81c320 的 Releasing percent-s 后仍是 0x0a 00，0x6be04b push 的 VA 0x840bdc 的 Main_Game 后仍是 0x0a 00，旧带 LF 引用正确、当前编辑错误；348 13708 到 13706 与 350 12676 到 12664 分别等于删除 1 对与 6 对换行转义。正确动作是恢复被删转义而非按缩水尺寸重钉 C16_FLOORS。DeepSeek 审计 #1491 21轮115秒无 OVERTIME，V1 至 V12 全 PASS，AUDIT_FINAL MISQUOTED_BINARY；指出 RTTI 短名归一化与 this 派生速记 74 宽于实测建立链。主会话复算 25/0，独立验证两处 ebp 原始字节与不同原始 RTTI 名、无 esp 到 ebp 帧建立、两条尾部 0a 字符串、节尺寸差与五行恢复位置；70 条 esi 写中 66 条有直接 mov esi,ecx 建立，审计 74 为宽口径速记、卡面 4 为严格分类标签，分开记录。未改实时门禁、不变量或 FACT_INDEX。证据 _r295/round19/EVIDENCE_R295_ROUND19.md。

'''
LOCK_ADD = '''ZZC · R295 第十九轮静态收口. 80 条严格 COL 表基址立即数写的归属：free #1489 hy4flash-free 重建 23 表 121 槽值，直方图 esi 70、edi 5、ecx 2、ebp 2、ebx 1；两处非帧 ebp 写 0x5cf987 c7450014eb7e00 属 0x7eeb14 DynamicVectorClass PAVMapSelection 的 this+0x54，0x76c3c1 c7450054ea7e00 属 0x7eea54 DynamicVectorClass PAVMSSfxEntry 的 esi+0x494，函数、表、RTTI、偏移均不同，OWNER_VERDICT DISTINCT_OBJECTS。C16 字节 claim 裁定：free #1490 hy4flash-free 与 DeepSeek 审计 #1491 及主会话复算一致判定 MISQUOTED_BINARY，0x81c320 的 Releasing percent-s 与 0x6be04b push 的 0x840bdc Main_Game 在二进制中尾部均有 0a 00，当前文档删转义属于文档回归；348 13708 到 13706、350 12676 到 12664 正好对应 1 对与 6 对转义删除，应恢复删除的转义而非按缩水尺寸重钉 floor。审计 #1491 21轮115秒无 OVERTIME，V1 至 V12 全 PASS；主会话复算 25/0，记录 66/70 esi 建立链口径差异。free #1489 20轮260秒、#1490 18轮143秒均无 OVERTIME。证据 _r295/round19/EVIDENCE_R295_ROUND19.md。门禁与 FACT_INDEX 未改，运行期对象身份留 win-main。

'''
BOARD_ADD = '''## R295-round19（2026-12-03）· 表基址写入归属与 C16 字节 claim 裁定

- 待答问题：80 条严格 COL 表基址寄存器相对写归属哪个对象；两处非帧 ebp 写是否同一构造器；348/350 被删的 LF 转义是否让文档偏离二进制。
- free #1489 hy4flash-free：23 表、121 槽值、80 写，直方图 esi70 edi5 ecx2 ebp2 ebx1；0x5cf987 写 0x7eeb14 MapSelection 的 this+0x54，0x76c3c1 写 0x7eea54 MSSfxEntry 的 esi+0x494，OWNER_VERDICT DISTINCT_OBJECTS；20轮260秒无 OVERTIME。
- free #1490 hy4flash-free：AUDIT_VERDICT MISQUOTED_BINARY，0x81c320 与 0x840bdc 两串在二进制中尾部均 0a 00，旧带 LF 引用正确；348 -2、350 -12 等于 1 对与 6 对转义删除；建议恢复转义而非重钉 floor。18轮143秒无 OVERTIME。
- DeepSeek 审计 #1491 21轮115秒无 OVERTIME，V1 至 V12 全 PASS，AUDIT_FINAL MISQUOTED_BINARY；主会话复算 25/0，记录审计 74 与严格分类 4 的口径差异、66/70 esi 建立链。无实时门禁、不变量、FACT_INDEX 改动，无游戏启动、无整段 detail、无孤儿。证据 _r295/round19/EVIDENCE_R295_ROUND19.md。
- 下轮待办：静态继续 80 条写中 66 条 mov esi,ecx 建立链的 this 对象身份与跨函数构造器归属；门禁恢复 348 行 19909 与 350 行 19983/19985/19987/19995 的 LF 转义以自然回到已钉 floor，另处理 C16b 48 节 416..463、C10 GATE_VER 现态与 C11 十二永不 FAIL id；台账 F24/F29 精度审计与 F23/F35 grade 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估；运行期值留 win-main，禁止元审计待办。
'''

print('=== BACKUPS ===')
old = {k: backup(k) for k in FILES}
board_lines = old['board'].count(b'\n')
assert board_lines == 255, board_lines
print('BOARD_LINES_BEFORE', board_lines, 'no archive needed (<260)')
print('=== WRITES ===')
write_once('common', old['common'] + COMMON_ADD.encode('utf-8'))
write_once('ledger', old['ledger'] + LEDGER_ADD.encode('utf-8'))
write_once('lock', old['lock'] + LOCK_ADD.encode('utf-8'))
write_once('board', old['board'] + BOARD_ADD.encode('utf-8'))
print('BOARD_LINES_AFTER', open(FILES['board'], 'rb').read().count(b'\n'))
