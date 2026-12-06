#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 反审：对 clock_r86.py 的全部结论另写实现复算。

规则（§2.12 规则 D / 本项目审计纪律）：
  * 不 import 被审脚本 clock_r86.py（不共代码路径）；
  * 不用 re 模块（被审脚本大量用 re 解析文件名与窗口；改用手写字符扫描）；
  * 读取的数据**相同**（磁盘上的快照名 + 卡 + harness.db），结论必须独立算出同一批数字。

本次反审要复算的数字：54 / 0 / 50 / 4 / 2.00 / 5 / 22
"""

import datetime
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
CARDS = os.path.join(R14, "_cards")
DB = "/home/t628/apps/harness/data/harness.db"
TZ = datetime.timezone(datetime.timedelta(hours=8))

FAILS = []
N = 0


def ck(name, cond, detail=""):
    global N
    N += 1
    print(("  PASS " if cond else "  FAIL ") + name + ("  | " + str(detail) if detail != "" else ""))
    if not cond:
        FAILS.append(name)


def parse_snapshot_name(fn):
    """STATUS_BOARD.before_r<NN>[add[k]]_<HHMMSS>.md -> (round:int, is_add:bool, hhmmss:str) 手写扫描。"""
    if not fn.startswith("STATUS_BOARD.before_r"):
        return None
    if not fn.endswith(".md"):
        return None
    i = len("STATUS_BOARD.before_r")
    j = i
    while j < len(fn) and "0" <= fn[j] <= "9":
        j += 1
    if j == i:
        return None
    rnd = int(fn[i:j])
    is_add = fn[j:j + 3] == "add"
    # 最后一个 '_' 之后是 6 位时分秒
    k = fn.rfind("_")
    if k < 0:
        return None
    stamp = fn[k + 1:-3]
    if len(stamp) != 6 or not stamp.isdigit():
        return None
    return (rnd, is_add, stamp)


def parse_card_name(fn):
    """R<NN>-XXX.md -> round:int or None（手写扫描，不用 re）。"""
    if not fn.startswith("R"):
        return None
    j = 1
    while j < len(fn) and "0" <= fn[j] <= "9":
        j += 1
    if j == 1 or j >= len(fn) or fn[j] != "-":
        return None
    return int(fn[1:j])


def dt_of(stamp):
    return datetime.datetime(int("2026"), 11, 22,
                             int(stamp[0:2]), int(stamp[2:4]), int(stamp[4:6]), tzinfo=TZ)


def main():
    # ---------- 1. 快照 ----------
    snap = {}
    for fn in os.listdir(BASE):
        p = parse_snapshot_name(fn)
        if not p:
            continue
        rnd, is_add, stamp = p
        if is_add:
            continue
        snap[rnd] = dt_of(stamp)
    print("反审：主快照 %d 份 %s" % (len(snap), sorted(snap)))
    # 自错 2（本轮）：第一版把预期写成 31（按 35..65 连续编号心算），实测 30 —— 因为 r41 无快照。
    # 教训同 §2.90：断言里的期望值也必须来自实测，不能来自「区间宽度」的心算。
    ck("R1 主快照份数 = 30（35..65 去重后，r41 缺快照）", len(snap) == 30, len(snap))

    # ---------- 2. 卡 ----------
    cards = []
    for fn in sorted(os.listdir(CARDS)):
        rnd = parse_card_name(fn)
        if rnd is None or rnd < 30:
            continue
        cards.append((rnd, fn, os.stat(os.path.join(CARDS, fn)).st_mtime))
    print("反审：派发卡 %d 张" % len(cards))

    ks = sorted(snap)
    prev_of = {}
    for idx, r in enumerate(ks):
        if idx > 0:
            prev_of[r] = snap[ks[idx - 1]]
    nxt_of = {}
    for idx, r in enumerate(ks):
        if idx + 1 < len(ks):
            nxt_of[r] = snap[ks[idx + 1]]

    # ---------- 3. 主判定 54 / 0 ----------
    testable = [(r, f, t) for (r, f, t) in cards if r in prev_of and r in nxt_of]
    hit_new = hit_old = 0
    for r, f, t in testable:
        tt = datetime.datetime.fromtimestamp(t, TZ)
        if prev_of[r] <= tt < snap[r]:
            hit_new += 1
        if snap[r] <= tt < nxt_of[r]:
            hit_old += 1
    print("反审：可判定 %d 张，H_NEW=%d，H_OLD=%d" % (len(testable), hit_new, hit_old))
    ck("R2 可判定卡 = 54", len(testable) == 54, len(testable))
    ck("R3 H_NEW 命中 = 54", hit_new == 54, hit_new)
    ck("R4 H_OLD 命中 = 0", hit_old == 0, hit_old)

    # ---------- 4. 位移剖面 50 / 4 ----------
    prof = {}
    for d in range(-3, 4):
        c = 0
        for r, f, t in testable:
            M = r + d
            if M in snap and M in nxt_of:
                tt = datetime.datetime.fromtimestamp(t, TZ)
                if snap[M] <= tt < nxt_of[M]:
                    c += 1
        prof[d] = c
    print("反审：位移剖面 %s" % prof)
    ck("R5 delta=-1 = 50", prof[-1] == 50, prof[-1])
    ck("R6 delta=-2 = 4", prof[-2] == 4, prof[-2])
    ck("R7 delta=0 = 0（放宽假说被否）", prof[0] == 0, prof[0])

    # ---------- 5. 零假设期望 2.00（手算，不用随机数） ----------
    lo, hi = min(snap.values()), max(snap.values())
    span = (hi - lo).total_seconds()
    exp = sum((snap[r] - prev_of[r]).total_seconds() / span for r, f, t in testable)
    print("反审：零假设期望命中 = %.4f（区间 %.0f s）" % (exp, span))
    ck("R8 零假设期望 ≈ 2.00（±0.05）", abs(exp - 2.00) <= 0.05, round(exp, 4))

    # ---------- 6. 5 条 FAIL 的自述行 at ----------
    dr = os.path.join(R14, "DISC_RECHECK.tsv")
    txt = open(dr, encoding="utf-8", newline="").read()
    lines = [l for l in txt.split("\n") if l]
    rows = [l.split("\t") for l in lines[1:]]
    target = {"3", "4", "22", "27", "28"}
    r55_lo, r55_hi = prev_of[55], snap[55]
    print("反审：重映射 R55 = [%s, %s)" % (r55_lo.strftime("%H:%M:%S"), r55_hi.strftime("%H:%M:%S")))
    got = 0
    got_ids = []
    for r in rows:
        if r[0] not in target:
            continue
        ap = os.path.join(ROOT, r[4].strip().replace("\\", "/"))
        body = open(ap, encoding="utf-8", errors="replace").read()
        mine = []
        for ln in body.splitlines():
            if not ln.startswith("DISC_RECHECK "):
                continue
            # 手写取 discipline 值
            k = ln.find("discipline=")
            if k < 0:
                continue
            v = ln[k + 11:k + 13]
            vv = ""
            for ch in v:
                if "0" <= ch <= "9":
                    vv += ch
                else:
                    break
            if vv == r[0]:
                mine.append(ln)
        if len(mine) != 1:
            print("  id %s 自述行数 %d" % (r[0], len(mine)))
            continue
        k = mine[0].find("at=")
        ats = mine[0][k + 3:k + 28]
        at = datetime.datetime.fromisoformat(ats)
        if r55_lo <= at < r55_hi:
            got += 1
            got_ids.append(r[0])
    print("反审：落在重映射 R55 窗口内的 = %d %s" % (got, got_ids))
    ck("R9 5 条全部落在重映射 R55 窗口内", got == 5, got)

    # ---------- 7. 窗口表条目数 22 ----------
    tab = os.path.join(R14, "recheck_verify.py")
    src = open(tab, encoding="utf-8", errors="replace").read()
    a = src.find("_ROUND_ROWS = [")
    b = src.find("\n]", a)
    block = src[a:b]
    cnt = 0
    for ln in block.split("\n"):
        s = ln.strip()
        if s.startswith("(") and "STATUS_BOARD.before_r" in s:
            cnt += 1
    print("反审：_ROUND_ROWS 条目数 = %d" % cnt)
    ck("R10 窗口表 22 条", cnt == 22, cnt)

    # ---------- 8. 反控：把卡时刻一律置为 09:00，H_NEW 应塌 ----------
    t0 = datetime.datetime(2026, 11, 22, 9, 0, 0, tzinfo=TZ)
    bad = sum(1 for r, f, t in testable if prev_of[r] <= t0 < snap[r])
    print("反审：反控（卡时刻置 09:00）H_NEW = %d" % bad)
    ck("R11 反控：位置错则判据不命中", bad == 0, bad)

    print()
    if FAILS:
        print("[exit 1] %d FAIL / %d : %s" % (len(FAILS), N, FAILS))
        return 1
    print("[exit 0] ALL-PASS %d checks" % N)
    return 0


if __name__ == "__main__":
    sys.exit(main())
