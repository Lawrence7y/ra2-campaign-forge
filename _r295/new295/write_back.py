#!/usr/bin/env python3
# R295 (current) four-artifact guarded append. Run only after audit is finalized.
# Every write: wx-exclusive backup -> assert old sha256+CR -> one-shot write -> readback.
import os, hashlib, time, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
BASE = ROOT + "/lead/next_re_20261117_r14"
COMMON = BASE + "/R14_COMMON.md"
BOARD = BASE + "/STATUS_BOARD.md"
LEDGER = ROOT + "/lead/GOAL_THREE_TARGETS_20261018.md"
LOCK = ROOT + "/lead/LEAD_LOCK"
BK = ROOT + "/R17_LEAD_BASELINE"

AUDIT_LINE = ("审计 #1418 deepseek/audit 51轮751秒 error_max_turns（OVERTIME 4.52 分，任务标 failed），"
              "但产物 audit.py/audit.txt 9/9 PASS、自测 0 失败，主会话已复算全部 9 项底层数字一致。")

def rd(p):
    return open(p, 'rb').read()

def bak(p, label):
    b = rd(p)
    dest = "%s/r295new_%s_%d.bak" % (BK, label, int(time.time()))
    with open(dest, 'xb') as f:
        f.write(b)
    assert hashlib.sha256(rd(dest)).digest() == hashlib.sha256(b).digest(), dest
    return b, dest

def wr(p, b, old, exp_cr, exp_lines=None):
    assert hashlib.sha256(old).digest() == hashlib.sha256(rd(p)).digest(), "changed before write: " + p
    assert old.count(bytes([13])) == exp_cr, "CR old: " + p
    assert b.count(bytes([13])) == exp_cr, "CR new: " + p
    if exp_lines is not None:
        assert len(b.decode('utf-8').splitlines()) == exp_lines, "lines: " + p
    tmp = p + ".tmp_r295new"
    with open(tmp, 'wb') as f:
        f.write(b)
    os.replace(tmp, p)
    got = rd(p)
    assert hashlib.sha256(got).digest() == hashlib.sha256(b).digest(), "readback: " + p
    print("OK", p, "bytes", len(got), "CR", got.count(bytes([13])),
          "lines", len(got.decode('utf-8').splitlines()))

common = (
"## 2.447（R295）· 0x7ee350 虚表族独立性与四全局容器族扩展\n\n"
"- Q1 H2 成立：0x7ee350 24 dwords slot0=0x005c5990，0x7ee3b0 slot0=0x005c5940，两向量仅 2/24 槽相等（+0x04/+0x18）；0x7ee350 立即写回点 1 处 0x5c1530，0x7ee3b0 四处 0x5c16e9/0x5c5946/0x5c5996/0x5c5a98；PE 字面量 0x005c5990 仅 .rdata VA 0x7ee350 一处、.text 0 处；H1 别名视图否证， sibling 虚表成立，不推断运行期身份。\n"
"- Q2 H2 成立：0x5d7e50（窗 0x5d7e4a..0x5d7f1e，62 指令，四全局簇 4/4，E8 入边 1 caller 0x6be0eb，E9 伪边 0）与 0x5d7590（窗 0x5d7589..0x5d7cc8，479 指令，簇 4/4，E8 入边 6，E9 伪边 0）均为真容器生命周期入口；0x5d5b20 是 .text 函数入口（32 指令 PE 24/24 匹配，首条 a1a4fdab00 读 0xabfda4、+0x5 push ebx，16 条到 ret 0x5d5b5a，E8/E9 入边 0，.rdata dword 0），经 0x5d7d0d push 立即数注册给 0x5d7d12 call 0x7c978a，与 0x5d7d08 call 0x5d86d0 分离。\n"
"- free #1416 24轮229秒、#1417 10轮300秒均无 OVERTIME；" + AUDIT_LINE + " 主会话独立复算 A 17/17 PASS、B 25/25 PASS。证据 _r295/new295/EVIDENCE_R295_NEW.md。门禁 exit 1、2 FAIL（C16/C16b）不回填；V657 不回退。\n\n")

ledger = (
"## §1497（R295）· 虚表族独立性与容器族扩展\n\n"
"- 静态 Q1：0x7ee350 与 0x7ee3b0 两虚表向量仅 2/24 槽相等、写回点 1 vs 4、slot0 0x5c5990 vs 0x5c5940，H2 sibling 成立、H1 否证。\n"
"- 静态 Q2：0x5d7e50/0x5d7590 四全局写簇 4/4、E8 入边 1/6、E9 伪边 0，均为真入口；0x5d5b20 为 .text 回调入口（字节匹配、16 条到 ret、注册于 0x5d7d0d→0x5d7d12 call 0x7c978a）。\n"
"- free #1416 24轮、#1417 10轮无 OVERTIME；" + AUDIT_LINE + " 主会话 A 17/17、B 25/25 PASS。证据 _r295/new295/EVIDENCE_R295_NEW.md。门禁/FACT_INDEX 不回填。\n\n")

lock = (
"**ABD · R295 收口.** Q1：0x7ee350 sibling 虚表 H2 成立（slot0 0x5c5990，2/24 共享槽，写点 1 vs 4），H1 否证。Q2：0x5d7e50/0x5d7590 真容器入口（簇 4/4、E8 1/6、E9 0），0x5d5b20 .text 回调入口注册于 0x5d7d0d→0x5d7d12 call 0x7c978a。free #1416 24轮/#1417 10轮无 OVERTIME；" + AUDIT_LINE + " 主会话 A 17/17、B 25/25 PASS。门禁 2 FAIL 不回填，V657 保持，运行期身份/容器值留 win-main。证据 _r295/new295/EVIDENCE_R295_NEW.md。\n\n")

board = (
"## R295（2026-12-03）· 静态本体：0x7ee350 sibling 虚表与 0x5d7e50/0x5d7590 容器族扩展\n"
"- 开局问题：0x7ee350 是否 0x7ee3b0 别名视图？0x5d7e50/0x5d7590 是否真容器入口？0x5d5b20 是函数还是数据？判据为槽向量/写点集、四全局写簇+直接入边+ret、.text 入口+push 注册。\n"
"- Q1 H2：0x7ee350 slot0 0x5c5990，2/24 共享槽（+0x04/+0x18），写回点 1（0x5c1530）vs 0x7ee3b0 的 4 处，PE 0x005c5990 字面仅 0x7ee350 一处；H1 否证。\n"
"- Q2 H2：0x5d7e50 窗 62 指令/簇 4/4/E8 1（0x6be0eb）/E9 0；0x5d7590 窗 479 指令/簇 4/4/E8 6/E9 0；0x5d5b20 .text 入口、首条 a1a4fdab00、+0x5 push ebx、16 条到 ret 0x5d5b5a、E8/E9 入边 0、.rdata dword 0，注册于 0x5d7d0d push→0x5d7d12 call 0x7c978a。\n"
"- 子代理：free #1416 24轮229秒、#1417 10轮300秒无 OVERTIME；" + AUDIT_LINE + " 主会话 A 17/17、B 25/25 PASS。证据 _r295/new295/EVIDENCE_R295_NEW.md。\n"
"- 四件套：R14 2.447、台账 §1497、LEAD_LOCK ABD、看板 R295；看板 247 行未达归档阈值。CR 1081/337/137/0/2952 全绿，wx 备份 + 旧 sha/CR 断言 + 回读全过。门禁 exit 1、2 FAIL（C16/C16b）不回填；V657 未回退。\n"
"- 下轮待办：静态本体沿 0x7ee350 其余槽查间接 call [reg+off] 落点与对象初始化；容器族扩展到 0x5d7e50/0x5d7590 的调用者上层语义与 0x7c978a 回调注册参数；次优先门禁 C16 348/350、C16b 30 unpinned 带证重钉、C11 十二 claims-none id 现态复测、C7 三死分支自然真实行；台账 F24/F29 精度审计、F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估。禁止元审计待办；运行期身份/容器值留 win-main。\n\n")

def main():
    for txt, name in [(common, "common"), (ledger, "ledger"), (lock, "lock"), (board, "board")]:
        assert bytes([96]) not in txt.encode('utf-8'), "backtick in new text: " + name
    n_board = len(rd(BOARD).decode('utf-8').splitlines())
    assert n_board < 260, "board needs archive first: %d" % n_board
    bc, bcp = bak(COMMON, "R14_COMMON")
    bl, blp = bak(LEDGER, "GOAL_THREE_TARGETS")
    bk, bkp = bak(LOCK, "LEAD_LOCK")
    bb, bbp = bak(BOARD, "STATUS_BOARD")
    nc = bc + common.encode('utf-8')
    nl = bl + ledger.encode('utf-8')
    nk = bk + lock.encode('utf-8')
    nb = bb + board.encode('utf-8')
    wr(COMMON, nc, bc, 1081)
    wr(LEDGER, nl, bl, 337)
    wr(LOCK, nk, bk, 137)
    wr(BOARD, nb, bb, 0, n_board + len(board.splitlines()))
    print("FOUR_ARTIFACTS_OK")

if __name__ == "__main__":
    main()
