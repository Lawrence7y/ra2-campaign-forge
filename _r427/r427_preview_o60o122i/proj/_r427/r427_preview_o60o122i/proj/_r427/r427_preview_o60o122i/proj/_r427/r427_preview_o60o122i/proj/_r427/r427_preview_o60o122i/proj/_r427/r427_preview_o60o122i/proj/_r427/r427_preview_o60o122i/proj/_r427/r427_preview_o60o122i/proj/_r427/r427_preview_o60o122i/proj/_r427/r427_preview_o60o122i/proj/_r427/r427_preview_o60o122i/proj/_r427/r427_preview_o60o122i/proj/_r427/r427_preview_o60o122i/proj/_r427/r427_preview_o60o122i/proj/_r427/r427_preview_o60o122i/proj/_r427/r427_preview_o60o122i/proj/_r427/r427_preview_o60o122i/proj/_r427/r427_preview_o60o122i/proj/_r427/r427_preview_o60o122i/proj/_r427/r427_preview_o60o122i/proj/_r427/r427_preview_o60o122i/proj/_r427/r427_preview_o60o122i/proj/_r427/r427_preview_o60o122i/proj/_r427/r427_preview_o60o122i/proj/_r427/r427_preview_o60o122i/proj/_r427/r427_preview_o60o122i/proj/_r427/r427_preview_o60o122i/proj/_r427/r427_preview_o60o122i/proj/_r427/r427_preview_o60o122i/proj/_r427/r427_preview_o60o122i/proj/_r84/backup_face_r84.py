#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · r75「没结账」是没写还是改了名（只读，不改任何既有文件）

R83 §DJ7 说 r75「四件套没结账」，但列的证据只有产物目录 2 个文件，
而那 2 个文件其实是**半边**（见 root_census_r84.py）。所以那条自述的证据基础是错的。

本脚本用一条**完全不看文件名**的观测面重测：按 **mtime 时间窗**筛
R17_LEAD_BASELINE/ 里的条目。理由：备份是写入前用 O_EXCL 造的，其 mtime
就等于写入时刻；若 r75 真给四件套留过备份，它们必然落在 r75 的时间窗内，
无论叫什么名字。

  M1  r75 时间窗（由产物文件 mtime 实测界定）内的基线条目清单
  M2  同法对照 r74 / r76（邻居必须有东西 ⇒ 不是整段时间都没备份）
  M3  「没结账」的两种可能：没写 vs 改了名 —— 用不看名字的判据分开

自测：P1-P4 / N1-N4，全 PASS 退出码 0。
"""

import json
import time
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R14 = ROOT / "lead" / "next_re_20261117_r14"
BASE = R14 / "R17_LEAD_BASELINE"
OUT = ROOT / "_r84"

STATS = {"n": 0, "fail": 0}
FAILS = []


def ck(name, cond, detail=""):
    STATS["n"] += 1
    if not cond:
        STATS["fail"] += 1
        FAILS.append(name)
    print(("  PASS " if cond else "  FAIL ") + name +
          (("  " + str(detail)) if detail != "" else ""))
    return cond


def fmt(t):
    return time.strftime("%m-%d %H:%M:%S", time.localtime(t))


def round_window(r):
    """某轮的写入时间窗 = 该轮全部产物文件的 mtime 闭区间（两个根都算）。"""
    fs = []
    for d in (ROOT / ("_r%d" % r), R14 / ("_r%d" % r)):
        if d.exists():
            fs += [p.stat().st_mtime for p in d.rglob("*") if p.is_file()]
    if not fs:
        return None
    return min(fs), max(fs)


def entries_in(lo, hi):
    out = []
    for f in BASE.iterdir():
        if not f.is_file():
            continue
        m = f.stat().st_mtime
        if lo <= m <= hi:
            out.append((m, f.name, f.stat().st_size))
    return sorted(out)


def main():
    print("=== R84 r75 备份面：没写 vs 改名 ===")

    # ---------------------------------------------------------- M1
    print("\n[M1] 各轮写入时间窗（两根产物 mtime 闭区间）")
    win = {}
    for r in (69, 74, 75, 76, 77, 78):
        w = round_window(r)
        if w:
            win[r] = w
            print("  r%-3d  %s .. %s  (跨 %.1f 分钟)"
                  % (r, fmt(w[0]), fmt(w[1]), (w[1] - w[0]) / 60.0))
    ck("P1 r75 有时间窗", 75 in win, win.get(75))

    # 碰撞前提：窗口不能宽到把邻居整个吞掉
    if 75 in win and 74 in win:
        print("  r74 窗尾 %s  /  r75 窗头 %s  ⇒ 是否重叠: %s"
              % (fmt(win[74][1]), fmt(win[75][0]), win[74][1] >= win[75][0]))
    if 75 in win and 76 in win:
        print("  r75 窗尾 %s  /  r76 窗头 %s  ⇒ 是否重叠: %s"
              % (fmt(win[75][1]), fmt(win[76][0]), win[75][1] >= win[76][0]))

    # ---------------------------------------------------------- M2
    print("\n[M2] 各轮时间窗内的基线条目（**不看文件名**）")
    res = {}
    for r in sorted(win):
        lo, hi = win[r]
        e = entries_in(lo, hi)
        res[r] = e
        print("  r%-3d  条目 %d 个" % (r, len(e)))
        for m, n, s in e:
            print("        %s  %8d  %s" % (fmt(m), s, n))

    ck("P2 r74 窗内有基线条目（⇒ 这条观测面在 r75 之前就在记录）",
       len(res.get(74, [])) > 0, len(res.get(74, [])))
    ck("P3 r76 窗内有基线条目（⇒ r75 之后也在记录）",
       len(res.get(76, [])) > 0, len(res.get(76, [])))
    ck("P4 r75 窗内**只有归档备份**（名字含 archive），四件套备份 0 条",
       len(res.get(75, [])) == 2 and all("archive" in n for _, n, _ in res.get(75, [])),
       [n for _, n, _ in res.get(75, [])])

    # ---------------------------------------------------------- M3
    print("\n[M3] 「没写」vs「改名」的分离判据")
    # 判据：四件套备份在任何命名约定下都必须含四个载体名之一。
    # 若 r75 窗内条目数 = 2 且两条都是 archive，则「改名」假说被排除：
    # 改名会产生**更多**条目，且名字里仍得能看出是给哪个载体备的份。
    n75 = len(res.get(75, []))
    n74 = len(res.get(74, []))
    n76 = len(res.get(76, []))
    print("  条目数：r74=%d  r75=%d  r76=%d" % (n74, n75, n76))
    print("  r75 条目名: %s" % [n for _, n, _ in res.get(75, [])])
    ck("N1 r75 窗内条目数**严格少于**两个邻居的最小值（⇒ 不是同一批东西改了名）",
       n75 < min(n74, n76), (n75, n74, n76))
    # 自错④（保留）：第一版把「名字含 STATUS_BOARD」当成四件套备份，可归档备份
    #   本身就叫 SUPERSEDED.before_r75_archive_STATUS_BOARD_…，于是被误算进来。
    #   归档备份与四件套备份是**两类不同载体**，必须用 archive 字样先剔除。
    FOUR_KEY = ("R14_COMMON", "LEAD_LOCK", "LEDGER", "GOAL_THREE", "STATUS_BOARD")

    def is_archive(n):
        return "archive" in n.lower()

    def is_four(n):
        return (not is_archive(n)) and any(k in n for k in FOUR_KEY)

    four75 = [n for _, n, _ in res.get(75, []) if is_four(n)]
    arch75 = [n for _, n, _ in res.get(75, []) if is_archive(n)]
    print("  r75 窗内：归档备份 %d 个 / 四件套备份 %d 个" % (len(arch75), len(four75)))
    ck("N2 r75 窗内**剔除归档备份后**四件套备份 = 0 条（⇒ 真的没写，不是改了名）",
       len(four75) == 0, four75)
    ck("N2b r75 窗内归档备份 = 2 条（⇒ 归档器确实跑了，不是整轮空转）",
       len(arch75) == 2, arch75)

    # 反控：把窗口放宽到 ±30 分钟，四件套备份应该在**别的轮**出现 ——
    # 证明这条算子本身能找到四件套备份（不是恒报 0）
    lo, hi = win[75]
    wide = entries_in(lo - 1800, hi + 3600)
    four_wide = [n for _, n, _ in wide if is_four(n)]
    print("  放宽到 [r75窗头-30min, r75窗尾+60min] 后条目 %d 个，其中四件套备份 %d 个"
          % (len(wide), len(four_wide)))
    for n in four_wide[:8]:
        print("        %s" % n)
    ck("N3 同一算子放宽窗口后**能**找到四件套备份（⇒ 不是恒报 0 的死算子）",
       len(four_wide) > 0, len(four_wide))
    # 自错⑤（保留）：第一版断言「放宽后找到的全来自 r76 及其后」，实测含 R74 的
    #   ——窗口往前扩 30 分钟必然把 r74 尾部框进来。正确的断言是：放宽找到的四件套备份
    #   **没有一个是 r75 的**（即 r75 自己一条都没留）。
    ck("N4 放宽后找到的四件套备份里**没有一条**是 r75 的（⇒ r75 那一刻确实断层）",
       all(not n.lower().startswith(("r75", "superseded.before_r75"))
           for n in four_wide), four_wide[:3])

    print("\n=== 汇总 ===")
    print("自测项 %d 项，FAIL %d" % (STATS["n"], STATS["fail"]))
    (OUT / "backup_face_r84.json").write_text(json.dumps({
        "windows": {str(k): [v[0], v[1]] for k, v in win.items()},
        "entries": {str(k): [(m, n, s) for m, n, s in v] for k, v in res.items()},
        "wide_four": four_wide,
        "stats": STATS,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if STATS["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
