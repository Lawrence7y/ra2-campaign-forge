#!/usr/bin/env python3
"""R296 guarded four-piece append for lead session 296b. wx backups + sha/CR assertions."""
import hashlib, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
BASE = ROOT + '/lead/next_re_20261117_r14'
COMMON = BASE + '/R14_COMMON.md'
LEDGER = ROOT + '/lead/GOAL_THREE_TARGETS_20261018.md'
LOCK = ROOT + '/lead/LEAD_LOCK'
BOARD = BASE + '/STATUS_BOARD.md'
BK = ROOT + '/R17_LEAD_BASELINE'
STAMP = time.strftime('%Y%m%dT%H%M%S')

def rd(p):
    return open(p, 'rb').read()
def sha(b):
    return hashlib.sha256(b).hexdigest()
def bak(p, label):
    b = rd(p)
    dest = f'{BK}/{STAMP}_R296B_{label}_{sha(b)[:10]}.bak'
    with open(dest, 'xb') as f:
        f.write(b)
    assert sha(rd(dest)) == sha(b)
    print('BAK', dest)
    return b
def wr(p, new, old, exp_cr, exp_lines=None):
    assert sha(rd(p)) == sha(old), 'changed before write: ' + p
    assert old.count(b'\r') == exp_cr and new.count(b'\r') == exp_cr, 'CR: ' + p
    if exp_lines is not None:
        assert len(new.decode('utf-8').splitlines()) == exp_lines, 'lines: ' + p
    tmp = p + '.tmp_r296b'
    with open(tmp, 'wb') as f:
        f.write(new)
    assert sha(rd(tmp)) == sha(new)
    import os
    os.replace(tmp, p)
    got = rd(p)
    assert sha(got) == sha(new), 'readback: ' + p
    print('WR', p, 'CR', got.count(b'\r'), 'lines', len(got.decode('utf-8').splitlines()), 'sha', sha(got)[:12])

common = (
"## 2.467 R296 static: capacity thunk caller census and callback attribution correction\n\n"
"Question: does the setter path into 0x7c8e17 supply a fixed callback to 0x7c8e25, and how many other static direct callers exist. "
"Free executor task 1497 used 21 turns and task 1498 used 25 turns, both no OVERTIME, and delivered raw-byte evidence. "
"Lead recompute 20/20 PASS: thunk 0x7c8e17 is six instructions 6a01 ff742408 e820060000 59 59 c3; "
"bridge 0x7c9442 is 16 instructions with direct calls only to 0x7c946e and 0x7d06e8 and zero E8/E9 to 0x7c8e25, "
"so the R295 round20 claim that the thunk tail-calls the real body is corrected. "
"Setter 0x5d8730 pushes 4 times its stack argument at 0x5d8752 and setter 0x5d8590 does the same at 0x5d85b6; "
"an additional call at 0x5d8704 belongs to the separate function 0x5d86d0 and uses shl eax,2. "
"Decoded direct callers of 0x7c8e17 total 2832, fake target 0x7c8e18 has zero. "
"Audit task 1499 used 31 turns with OVERTIME and reported 11 PASS, 5 FAIL, AUDIT_FINAL PARTIAL; "
"lead rule-D recompute 9/9 plus followup 6/6 confirms the corrections: only one [ebp+0x18] call before the first ret, "
"0x5d86cb is five nops before real entry 0x5d86d0, 171 source expressions contain 133 or 137 numeric values, "
"six global expressions cover five addresses, and both direct callers 0x4015d2 and 0x734e93 of 0x7c8e25 push fixed 0x7c8d20. "
"Verdict: 0x7c8e17 capacity argument is caller-dependent; 0x7c8e25 fifth argument is fixed 0x7c8d20 at its two known static callers; "
"the two data flows must not be conflated. No runtime identity is claimed. Evidence _r296/EVIDENCE_R296_FINAL.md.\n\n")

ledger = (
"## §1517 R296 capacity thunk 调用面普查与回调归属订正\n\n"
"free 任务 1497（21 轮）与 1498（25 轮）交付：0x7c8e17 六指令薄壳调 0x7c9442，桥 16 指令不调 0x7c8e25；"
"全语料 2832 个精确 E8 调用、伪目标零；两个 setter 主路径各压入 4 倍栈参。审计 1499 31 轮带 OVERTIME 报 PARTIAL，"
"主会话规则 D 复算 20/20、9/9、6/6：首次 ret 前仅一次 [ebp+0x18] 调用；0x5d8704 属 0x5d86d0 而非 0x5d8590；"
"171 是源表达式数，数值 133 或 137；6 条全局源表达式覆盖 5 地址；0x7c8e25 的两个静态调用者 0x4015d2/0x734e93 均 push 0x7c8d20。证据 _r296/EVIDENCE_R296_FINAL.md。\n\n")

lock = (
"VVV · R296 静态收口. 0x7c8e17 是通用容量分配入口，2832 个直接 E8 调用；"
"0x7c9442 只调 0x7c946e/0x7d06e8，不是 0x7c8e25 的桥，R295 round20 尾调表述订正。"
"setter 0x5d8730/0x5d8590 压入 4 倍栈参，0x5d8704 属独立函数 0x5d86d0。"
"audit 1499 31 轮 OVERTIME，PARTIAL；主会话 20/20 加 9/9 加 6/6 PASS。"
"0x7c8e25 的两个静态调用者 push 固定 0x7c8d20，符号无名；不主张运行期身份。"
"未取得：0x7c8d20 语义、0x7c8e17 与 0x7c8b3d 释放器配对、171 源表达式与 5 地址的运行时含义。证据 _r296/EVIDENCE_R296_FINAL.md。\n\n")

board = (
"## R296 第二轮 · 0x7c8e17 调用面普查与回调归属订正\n"
"- 开局问题：setter 是否给 0x7c8e25 传固定回调；全程序是否只有两个调用者。判据为实参建立指令、精确 E8/E9 目标、PE 原字节回读。\n"
"- free #1497 21 轮与 #1498 25 轮均无 OVERTIME：薄壳 0x7c8e17 六指令；桥 0x7c9442 16 指令且不调 0x7c8e25；2832 个直接调用，伪目标零；setter 压入 4 倍栈参。\n"
"- DeepSeek 审计 #1499 31 轮 740 秒带 OVERTIME，AUDIT_FINAL PARTIAL，11 PASS/5 FAIL；主会话规则 D 复算 20/20、9/9、6/6。订正：首次 ret 前仅一次 [ebp+0x18] 调用；0x5d8704 属 0x5d86d0；171 为源表达式数（数值 133/137）；6 条全局表达式覆盖 5 地址。\n"
"- 0x7c8e25 的两个静态调用者 0x4015d2/0x734e93 均 push 0x7c8d20，该入口无名；与 0x7c8e17 容量实参属不同数据流，不主张运行期身份。\n"
"- 门禁 exit/FACT_INDEX 未改；无 gamemd 启动、无整段 detail、无孤儿。看板开局 258 行无需归档；证据 _r296/EVIDENCE_R296_FINAL.md。\n"
"- 下轮待办：静态继续追 0x7c8d20 的函数体与调用协议、0x7c8e17 与 0x7c8b3d 释放器配对，以及 171 源表达式中 5 个全局地址的语义；次优先处理 C16/C16b 自然真实行、C11 十二永不 FAIL id、F24/F29 精度审计与 F23/F35 grade 裁定；运行期值留 win-main，禁止元审计待办。\n\n")

def main():
    for s in (common + ledger + lock + board):
        assert '`' not in s
    bc = bak(COMMON, 'R14_COMMON')
    bl = bak(LEDGER, 'LEDGER')
    bk = bak(LOCK, 'LEAD_LOCK')
    bb = bak(BOARD, 'BOARD')
    wr(COMMON, bc + common.encode('utf-8'), bc, 1081)
    wr(LEDGER, bl + ledger.encode('utf-8'), bl, 337)
    wr(LOCK, bk + lock.encode('utf-8'), bk, 137)
    wr(BOARD, bb + board.encode('utf-8'), bb, 0, len(bb.decode('utf-8').splitlines()) + len(board.splitlines()))
    assert len(rd(BOARD).decode('utf-8').splitlines()) <= 300
    print('FOUR_ARTIFACTS_OK')

if __name__ == '__main__':
    main()
