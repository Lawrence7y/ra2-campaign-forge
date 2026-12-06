#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R86 · 轮次窗口表的语义裁决：用「派发卡 mtime」这条从未用过的独立时钟。

背景（为什么需要新证据）
  R57 §CJ1 已推出「第 N 轮工作区间 = [board_r(N-1), board_rN)」，并把 20 条窗口重映射；
  R68 §CW7 用 recheck_verify 的 selftest 否掉了重映射（「全量重映射 → 4/5」）；
  R71 §CY5 又证明 selftest 是**自证循环**（表与样本同一人按同一口径写，用一者验另一者）。
  ⇒ 于是「表该不该重映射」在 R68 之后既没被证实也没被证伪，门禁 5 FAIL 一直挂着。

本轮换观测面：`_cards/R{N}-T*.md` 的 mtime。
  * 它是**派发时刻**（轮次一开始就写卡），不是「我什么时候写看板」，与 board 快照**无派生关系**；
  * 表的两套语义给出可判别的预测：
      H_OLD（现行表）  ：第 N 轮工作 ∈ [board_rN, board_r(N+1))
      H_NEW（R57 提案）：第 N 轮工作 ∈ [board_r(N-1), board_rN)
  * 两种预测**互斥**，一张卡只能落一边 ⇒ 不需要任何主观阈值。

纪律：本脚本只读，不写任何 live 文件。所有数字实测后打印，失败项计 FAIL 并退出 1。
"""

import datetime
import glob
import io
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
CARDS = os.path.join(R14, "_cards")
TZ = datetime.timezone(datetime.timedelta(hours=8))
DATE = "2026-11-22"

FAILS = []
CHECKS = 0


def ck(name, cond, detail=""):
    global CHECKS
    CHECKS += 1
    print(("  PASS " if cond else "  FAIL ") + name + (("  | " + str(detail)) if detail != "" else ""))
    if not cond:
        FAILS.append(name)
    return cond


def hhmmss(s):
    return datetime.datetime.strptime(DATE + s, "%Y-%m-%d%H%M%S").replace(tzinfo=TZ)


def load_snapshots():
    """{(N): datetime}  —— 只取非 add 的主快照（add 是同日补记，不是轮次边界）。"""
    snap, add = {}, {}
    for p in glob.glob(os.path.join(BASE, "STATUS_BOARD.before_r*_*.md")):
        m = re.match(r"^STATUS_BOARD\.before_r(\d+)(add\d*)?_(\d{6})\.md$", os.path.basename(p))
        if not m:
            continue
        N = int(m.group(1))
        if m.group(2):
            add.setdefault(N, []).append(hhmmss(m.group(3)))
        else:
            snap[N] = hhmmss(m.group(3))          # 同名多份时取最后赋值（文件名时刻唯一）
    return snap, add


def load_cards():
    """[(N, path, mtime)] —— 只取以 R{N}- 开头的派发卡；R17-Rxx 这类「轮内编号」不算轮次卡。"""
    out = []
    for p in sorted(glob.glob(os.path.join(CARDS, "R*-*"))):
        b = os.path.basename(p)
        m = re.match(r"^R(\d{2,3})-", b)
        if not m:
            continue
        N = int(m.group(1))
        if N < 30:            # R16/R17 是「任次编号」，不是 35+ 的轮次编号
            continue
        out.append((N, b, os.stat(p).st_mtime))
    return out


def in_win(t, lo, hi):
    return lo <= t < hi


def windows(snap, mode):
    """mode='old' -> [board_rN, board_r(N+1)) ; mode='new' -> [board_r(N-1), board_rN)"""
    w = {}
    ks = sorted(snap)
    for N in ks:
        if mode == "old":
            nxt = [k for k in ks if k > N]
            if nxt:
                w[N] = (snap[N], snap[nxt[0]])
        else:
            prv = [k for k in ks if k < N]
            if prv:
                w[N] = (snap[prv[-1]], snap[N])
    return w


def main():
    snap, add = load_snapshots()
    cards = load_cards()
    print("=== R86 窗口语义裁决（独立时钟 = 派发卡 mtime） ===")
    print("主快照 %d 份：%s" % (len(snap), sorted(snap)))
    print("补记快照 %d 个轮次：%s" % (len(add), sorted(add)))
    print("派发卡（R30+ 且形如 R{N}-*）%d 张" % len(cards))
    print()

    w_old = windows(snap, "old")
    w_new = windows(snap, "new")

    # ---------- 主判定 ----------
    testable = [(N, b, t) for (N, b, t) in cards if N in w_old and N in w_new]
    print("--- A. 主判定：两种预测互斥 ---")
    print("%-6s %-34s %-9s %-6s %-6s" % ("R", "card", "mtime", "H_OLD", "H_NEW"))
    n_old = n_new = 0
    for N, b, t in testable:
        tt = datetime.datetime.fromtimestamp(t, TZ)
        ho = in_win(tt, *w_old[N])
        hn = in_win(tt, *w_new[N])
        n_old += ho
        n_new += hn
        print("%-6d %-34s %-9s %-6s %-6s" % (N, b[:34], tt.strftime("%H:%M:%S"), "HIT" if ho else ".", "HIT" if hn else "."))
    print()
    print("可判定卡 %d 张：H_OLD 命中 %d，H_NEW 命中 %d，两边都不中 %d"
          % (len(testable), n_old, n_new, len(testable) - n_old - n_new))
    ck("A1 每张卡至多落一边（两假设互斥）", n_old + n_new <= len(testable), "%d+%d<=%d" % (n_old, n_new, len(testable)))
    ck("A2 H_OLD 命中为 0", n_old == 0, n_old)
    ck("A3 H_NEW 命中过半", n_new * 2 > len(testable), "%d/%d" % (n_new, len(testable)))

    # ---------- B. 位移剖面：不是「N-1 的特权」，而是整体偏移 ----------
    print()
    print("--- B. 位移剖面：卡 mtime 落在 W_OLD[N+delta] 的计数（delta 从 -3 到 +3） ---")
    prof = {}
    for delta in range(-3, 4):
        c = 0
        for N, b, t in testable:
            M = N + delta
            if M in w_old and in_win(datetime.datetime.fromtimestamp(t, TZ), *w_old[M]):
                c += 1
        prof[delta] = c
        print("  delta=%+d : %d" % (delta, c))
    ck("B1 峰值唯一且落在 delta=-1", max(prof.values()) == prof[-1] and
       sum(1 for v in prof.values() if v == prof[-1]) == 1, prof)
    ck("B2 delta=0 与 delta=-2 都远低于峰值", prof[0] * 4 < prof[-1] and prof[-2] * 4 < prof[-1],
       "d0=%d d-2=%d peak=%d" % (prof[0], prof[-2], prof[-1]))

    # ---------- C. 零假设：若卡时刻与该轮无关，命中率应等于窗口宽度占比 ----------
    print()
    print("--- C. 零假设（窗口宽度占比）+ 蒙特卡洛 ---")
    span_lo = min(snap.values())
    span_hi = max(snap.values())
    span = (span_hi - span_lo).total_seconds()
    exp = 0.0
    for N, b, t in testable:
        lo, hi = w_new[N]
        exp += (hi - lo).total_seconds() / span
    print("观测区间 %s..%s 共 %.0f s" % (span_lo.strftime("%H:%M:%S"), span_hi.strftime("%H:%M:%S"), span))
    print("若卡时刻与轮次无关，H_NEW 期望命中 = %.2f 张" % exp)
    rnd = random.Random(20261123)
    better = 0
    TRIALS = 20000
    for _ in range(TRIALS):
        c = 0
        for N, b, t in testable:
            lo, hi = w_new[N]
            u = rnd.uniform(span_lo.timestamp(), span_hi.timestamp())
            c += in_win(datetime.datetime.fromtimestamp(u, TZ), lo, hi)
        if c >= n_new:
            better += 1
    pval = (better + 1) / (TRIALS + 1)
    print("蒙特卡洛 %d 次：命中 >= 观测(%d) 的比例 = %.6f" % (TRIALS, n_new, pval))
    ck("C1 H_NEW 观测显著高于零假设", pval < 1e-4, "p=%.2e" % pval)
    ck("C2 期望值远小于观测", exp < n_new / 4.0, "exp=%.2f obs=%d" % (exp, n_new))

    # ---------- D. 那 5 条 FAIL 的自述行在重映射窗口内的落点 ----------
    print()
    print("--- D. 门禁 5 条 FAIL（id 3/4/22/27/28）在重映射 R55 窗口内的落点 ---")
    dr = os.path.join(R14, "DISC_RECHECK.tsv")
    rows = [l.split("\t") for l in io.open(dr, encoding="utf-8", newline="").read().split("\n") if l][1:]
    lo55, hi55 = w_new[55]
    print("重映射后 R55 = [%s, %s)" % (lo55.strftime("%H:%M:%S"), hi55.strftime("%H:%M:%S")))
    print("现行表     R55 = [%s, %s)" % (w_old[55][0].strftime("%H:%M:%S"), w_old[55][1].strftime("%H:%M:%S")))
    inside_new = inside_old = 0
    for r in rows:
        if r[0] not in ("3", "4", "22", "27", "28"):
            continue
        ap = os.path.join(ROOT, r[4].strip().replace("\\", "/"))
        txt = io.open(ap, encoding="utf-8", errors="replace").read()
        mine = [l for l in txt.splitlines()
                if l.startswith("DISC_RECHECK ") and re.search(r"\bdiscipline=%s\b" % r[0], l)]
        if len(mine) != 1:
            print("  id %-3s !! 自述行数量异常 %d" % (r[0], len(mine)))
            continue
        at = datetime.datetime.fromisoformat(re.match(r"^DISC_RECHECK discipline=\d+ round=R\d+ at=(\S+) ", mine[0]).group(1))
        io_ = in_win(at, lo55, hi55)
        o_ = in_win(at, *w_old[55])
        inside_new += io_
        inside_old += o_
        print("  id %-3s at=%s  H_OLD=%-3s H_NEW=%s" % (r[0], at.strftime("%H:%M:%S"), "HIT" if o_ else ".", "HIT" if io_ else "."))
    ck("D1 5 条在现行表下全落在窗口外", inside_old == 0, inside_old)
    ck("D2 5 条在重映射表下全部落在窗口内", inside_new == 5, inside_new)

    # ---------- E. 反控：改动被测参数后结果必须变（§2.90 待立的纪律） ----------
    print()
    print("--- E. 反控 ---")
    # E1 把卡 mtime 整体后移 8 分钟（等价于「晚一点才写卡」），H_NEW 命中应显著下降
    shift = datetime.timedelta(minutes=8)
    n_new2 = sum(1 for N, b, t in testable
                 if in_win(datetime.datetime.fromtimestamp(t, TZ) + shift, *w_new[N]))
    print("  E1 卡时刻整体 +8min 后 H_NEW 命中 = %d（原 %d）" % (n_new2, n_new))
    ck("E1 反控：+8min 后命中下降（判据对时刻敏感）", n_new2 < n_new, "%d < %d" % (n_new2, n_new))
    # E2 把窗口整体后移一轮后再测 H_NEW，命中应塌到接近 0（等价于「表错位两轮」）
    n_new3 = sum(1 for N, b, t in testable
                 if (N + 1) in w_new and in_win(datetime.datetime.fromtimestamp(t, TZ), *w_new[N + 1]))
    print("  E2 用 W_NEW[N+1] 去测同一批卡，命中 = %d" % n_new3)
    ck("E2 反控：错位一轮命中塌掉", n_new3 * 5 < n_new, "%d vs %d" % (n_new3, n_new))
    # E3 把 at 换成产物 mtime（另一时钟），5 条应仍落在重映射窗口内 ⇒ 双时钟同向
    same = 0
    for r in rows:
        if r[0] not in ("3", "4", "22", "27", "28"):
            continue
        ap = os.path.join(ROOT, r[4].strip().replace("\\", "/"))
        mt = datetime.datetime.fromtimestamp(os.stat(ap).st_mtime, TZ)
        same += in_win(mt, lo55, hi55)
    print("  E3 改用产物 mtime 作时钟，落在重映射 R55 窗口内的 = %d/5" % same)
    ck("E3 双时钟同向（mtime 与自述 at 都指向重映射窗口）", same == 5, same)

    # ---------- F. 第三时钟：harness.db 的任务生命周期（机器写入，无人为） ----------
    print()
    print("--- F. 第三时钟：harness tasks.created_at/finished_at（机器写，非人手） ---")
    dbp = "/home/t628/apps/harness/data/harness.db"
    f_tested = f_inside = 0
    if os.path.isfile(dbp):
        import sqlite3
        con = sqlite3.connect("file:%s?mode=ro" % dbp, uri=True)
        try:
            # 自错 9（本轮，由重跑抓出）：第一版加了 finished_at is not null，把**正在运行**的
            # 主会话过滤掉了。于是 R86 自己那两张卡（写在运行中的 #72 窗口内）被判「不在任何任务窗内」，
            # F1 变成 12/13。这是「判据依赖运行时刻的 DB 状态」—— 一个会随重跑而翻转的断言。
            # 改为把运行中任务的窗口右端取「现在」，判据对整改前后都成立。
            import time as _t
            trows = list(con.execute(
                "select id,title,created_at,started_at,finished_at from tasks "
                "where source='re-main' and started_at is not null order by id"))
            trows = [(i, ti, cr, st, (fi if fi is not None else int(_t.time())))
                     for (i, ti, cr, st, fi) in trows]
        finally:
            con.close()
        # 标题形如 "R17-R84 主会话 ..." -> 轮号
        # 同一轮可能有多条主会话任务（被打断后重启、max_turns 自动续跑）=> 取该轮任务窗的并集。
        # 自错 1（本轮）：第一版用「该轮最早的卡」去比对**每一条**任务窗，重启/续跑的那条必然漏，
        #   实测 12/16 就判 FAIL —— 那是判据错（分子分母不配对），不是事实错。
        card_by_round, win_by_round = {}, {}
        for N, b, t in cards:
            card_by_round.setdefault(N, []).append(t)
        for tid, title, cr, st, fin in trows:
            m = re.search(r"R17-R(\d+)", title or "")
            if m:
                win_by_round.setdefault(int(m.group(1)), []).append((tid, st, fin))
        print("%-5s %-6s %-9s %-26s %s" % ("round", "cards", "card_min", "task windows of that round", "any"))
        for N in sorted(card_by_round):
            if N not in win_by_round:
                continue
            cms = card_by_round[N]
            tw = win_by_round[N]
            hit = any(any(st <= t <= fin for _tid, st, fin in tw) for t in cms)
            f_tested += 1
            f_inside += hit
            desc = ", ".join("#%d %s-%s" % (tid,
                                            datetime.datetime.fromtimestamp(st, TZ).strftime("%H:%M"),
                                            datetime.datetime.fromtimestamp(fin, TZ).strftime("%H:%M"))
                             for tid, st, fin in tw)
            print("%-5d %-6d %-9s %-26s %s" % (
                N, len(cms),
                datetime.datetime.fromtimestamp(min(cms), TZ).strftime("%H:%M:%S"),
                desc[:26], "HIT" if hit else "."))
        ck("F1 每轮的卡都能落在该轮某条任务窗内", f_tested > 0 and f_inside == f_tested,
           "%d/%d" % (f_inside, f_tested))
        ck("F2 样本量足够（>=10 轮）", f_tested >= 10, f_tested)
        # F3 反控：把卡时刻整体后移 10 分钟，命中应下降
        if f_tested:
            f_shift = 0
            for N in sorted(card_by_round):
                if N not in win_by_round:
                    continue
                tw = win_by_round[N]
                f_shift += any(any(st <= t + 600 <= fin for _tid, st, fin in tw) for t in card_by_round[N])
            print("  F3 反控：卡时刻 +10min 后命中的轮次 = %d（原 %d）" % (f_shift, f_inside))
            ck("F3 反控：+10min 命中下降", f_shift < f_inside, "%d < %d" % (f_shift, f_inside))
    else:
        ck("F0 harness.db 存在", False, dbp)

    # ---------- G. 只测量不改判据：内存里重映射窗口后，门禁 30 行的完整重算 ----------
    print()
    print("--- G. 内存重映射（live 一字未改）后 verify_recheck_line 的 30 行重算 ---")
    sys.path.insert(0, R14)
    try:
        import recheck_verify as V
    except Exception as e:
        ck("G0 导入 recheck_verify", False, repr(e))
        V = None
    g_old_ok = g_new_ok = g_err = 0
    if V is not None:
        def run_all():
            ok = err = 0
            detail = []
            for r in rows:
                try:
                    o, d = V.verify_recheck_line(ROOT, r)
                except Exception as e:
                    o, d = False, "exc:%r" % e
                if o:
                    ok += 1
                elif "no round window" in str(d) or "outside R" in str(d) or "round_no" in str(d):
                    err += 1
                detail.append((r[0], o, str(d)[:60]))
            return ok, err, detail

        g_old_ok, _, det_old = run_all()
        # 原地替换窗口表（内存），只此一个变量
        saved = dict(V.ROUND_WINDOWS)
        V.ROUND_WINDOWS.clear()
        for N in sorted(snap):
            prv = [k for k in sorted(snap) if k < N]
            if prv:
                V.ROUND_WINDOWS[N] = (snap[prv[-1]], snap[N], "(remap r86)", "(remap r86)")
        g_new_ok, _, det_new = run_all()
        V.ROUND_WINDOWS.clear()
        V.ROUND_WINDOWS.update(saved)
        print("  现行表  ok=%d/30" % g_old_ok)
        print("  重映射  ok=%d/30" % g_new_ok)
        print("  恢复后  ROUND_WINDOWS 条目数 = %d（与原始一致=%s）" % (len(V.ROUND_WINDOWS), len(saved) == len(V.ROUND_WINDOWS)))
        ck("G1 live 窗口表已原样恢复", len(V.ROUND_WINDOWS) == len(saved))
        ck("G2 重映射后 ok 严格增加", g_new_ok > g_old_ok, "%d > %d" % (g_new_ok, g_old_ok))
        # 关键：增加的必须恰好是那 5 条，不许有第 6 条被顺带放过
        gained = [r[0] for (r, a, b) in zip(rows, det_old, det_new) if (not a[1]) and b[1]]
        lost = [r[0] for (r, a, b) in zip(rows, det_old, det_new) if a[1] and (not b[1])]
        print("  由 FAIL 变 PASS 的行 = %s" % sorted(gained, key=int))
        print("  由 PASS 变 FAIL 的行 = %s" % sorted(lost, key=int))
        ck("G3 新增通过的恰好是 3/4/22/27/28", sorted(gained, key=int) == ["3", "4", "22", "27", "28"], gained)
        ck("G4 没有任何行被顺带放过或反向", lost == [], lost)

        # G5 关键边界（必须登记，否则未来会有人拿 G2/G3 当「语义正确」的证据）
        #   把窗口放宽到全天，通过的行与重映射**完全相同** ⇒ 在门禁层，重映射与放宽不可区分。
        #   G2/G3 只证「重映射没有顺带放过」，不证「重映射语义对」。
        #   语义正确性由 A/B/C/F 段（三条独立时钟 + 位移剖面）承担，不由本段承担。
        V.ROUND_WINDOWS.clear()
        for N in sorted(snap):
            V.ROUND_WINDOWS[N] = (datetime.datetime(2026, 11, 22, 0, 0, 0, tzinfo=TZ),
                                  datetime.datetime(2026, 11, 22, 23, 59, 59, tzinfo=TZ), "widen", "widen")
        g_widen_ok, _, det_widen = run_all()
        V.ROUND_WINDOWS.clear()
        V.ROUND_WINDOWS.update(saved)
        widen_set = sorted([r[0] for (r, a, c) in zip(rows, det_new, det_widen) if c[1]], key=int)
        print("  全天放宽 ok=%d  与重映射是否可区分=%s" % (g_widen_ok, "否（同集合）" if g_widen_ok == g_new_ok else "是"))
        ck("G5 已登记边界：门禁层无法区分「重映射」与「放宽」",
           g_widen_ok == g_new_ok, "widen=%d remap=%d" % (g_widen_ok, g_new_ok))
        # G6 因此必须同时给出「区分重映射与放宽」的外部手段 —— 位移剖面必须精确
        #   放宽预测「卡落在任何窗口」，重映射预测「精确落在 delta=-1」。实测 delta=0 命中 0 => 精确。
        ck("G6 外部区分手段成立：delta=0 命中为 0（放宽会预测非零）", prof[0] == 0, prof[0])

    print()
    if FAILS:
        print("[exit 1] %d FAIL / %d checks : %s" % (len(FAILS), CHECKS, FAILS))
        return 1
    print("[exit 0] ALL-PASS  %d checks" % CHECKS)
    return 0


if __name__ == "__main__":
    sys.exit(main())
