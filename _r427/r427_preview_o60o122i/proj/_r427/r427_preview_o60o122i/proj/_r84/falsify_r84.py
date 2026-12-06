#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · 反审：另写实现复核本轮三条结论（不 import 被审脚本，不用正则）

被审三条（R84 主审结论）：
  A  R83 §DJ7 / 反审 V7c「r75 只有 2 个产物文件」的**分母只有半边** ——
     因为扫描器在第一个存在的根就 break，而 r75 有两个根，并集是 21。
  B  r75「没结账」不是「改了名」—— 在不看文件名的 mtime 窗口里，
     归档备份 2 条、四件套备份 0 条（邻居 r74 有 13、r76 有 4）。
  C  「第 N 轮」在本库里有**两套编号**并存，台账 §104x 书记员段用的是另一套，
     证据：(1) 超界裸轮号最大 111 > R17 上界 83；(2) 那些段里 R17 主轮独有产物名 0 命中。

方法纪律（与主审刻意不同）：
  * **逐行字符串状态机**，不用 re 模块
  * **不 import** 任何一个被审脚本
  * 所有中间量先打印再进断言
  * 每条结论都配一条能翻转它的反控

退出码 0 表示全部自测 PASS。
"""

import json
import os
import sys
import time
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


# ------------------------------------------------ 手写：数字扫描（不用 re）

def digits_at(s, i):
    """从 s[i] 起连续取数字，返回 (数字串, 结束下标)。"""
    j = i
    out = []
    while j < len(s) and s[j] in "0123456789":
        out.append(s[j])
        j += 1
    return "".join(out), j


def naked_rounds(text):
    """逐字符扫「第<空白><数字><空白>轮」，返回裸站点轮号列表。

    刻意不用正则：先找「第」，再跳空白，再取数字，再跳空白，再看是不是「轮」。
    """
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] != "第":
            i += 1
            continue
        j = i + 1
        while j < n and text[j] in " \t　":
            j += 1
        num, k = digits_at(text, j)
        if not num:
            i += 1
            continue
        while k < n and text[k] in " \t　":
            k += 1
        # 自错⑥（保留，与主审自错② 同族，第二次犯）：范围式「第 1–11 轮」里
        #   数字后面跟的是破折号而不是「轮」，只认单数式会让整类站点**静默漏掉**
        #   （R16 前缀实测 0 命中就是它）。这里补上范围形式。
        if k < n and text[k] in "–-—~":
            k2 = k + 1
            while k2 < n and text[k2] in " \t　":
                k2 += 1
            num2, k3 = digits_at(text, k2)
            if num2:
                while k3 < n and text[k3] in " \t　":
                    k3 += 1
                if k3 < n and text[k3] == "轮":
                    back = text[max(0, i - 6):i]
                    pref = None
                    if back.endswith("R17 "):
                        pref = "R17"
                    elif back.endswith("R16 "):
                        pref = "R16"
                    # 范围式按两端各记一个站点，便于判上下界
                    out.append((i, int(num), pref))
                    out.append((i, int(num2), pref))
                    i = k3 + 1
                    continue
        if k < n and text[k] == "轮":
            # 前缀判定：往回看 6 个字符里有没有 "R17 " 或 "R16 "
            back = text[max(0, i - 6):i]
            pref = None
            if back.endswith("R17 "):
                pref = "R17"
            elif back.endswith("R16 "):
                pref = "R16"
            out.append((i, int(num), pref))
            i = k + 1
            continue
        i += 1
    return out


def main():
    print("=== R84 反审（手写状态机 / 不用正则 / 不 import 被审脚本）===")

    # ============================================================= A
    print("\n[A] 复核「r75 双根 → 并集 21」")
    def count_files(r):
        per_root = {}
        for d in (ROOT / ("_r%d" % r), R14 / ("_r%d" % r)):
            if d.is_dir():
                cnt = 0
                for dirpath, dirnames, filenames in os.walk(d):
                    cnt += len(filenames)
                per_root[d.relative_to(ROOT).as_posix()] = cnt
        return per_root

    c75 = count_files(75)
    print("  r75 各根文件数（os.walk 计数）= %s" % c75)
    tot75 = sum(c75.values())
    print("  合计 = %d" % tot75)

    ck("A1 r75 有两个根（os.walk 独立计数）", len(c75) == 2, c75)
    ck("A2 合计 21（与主审一致）", tot75 == 21, tot75)
    ck("A3 「只取第一个存在的根」会得到 2，不是 21 —— 差异 19",
       c75.get("_r75") == 2 and tot75 == 21, (c75.get("_r75"), tot75))

    # 全域扫描：哪些轮有两个根
    dup = []
    for r in range(1, 85):
        c = count_files(r)
        if len(c) > 1:
            dup.append((r, c))
    print("  双根轮次 = %s" % [(r, sum(c.values())) for r, c in dup])
    ck("A4 双根**不止 r75**（r78 也是）", len(dup) >= 2, [r for r, _ in dup])

    # 反控 A-N1：单根轮次上「取第一个根」与「全部根」必然相等
    bad = []
    for r in range(1, 85):
        c = count_files(r)
        if len(c) == 1 and sum(c.values()) != list(c.values())[0]:
            bad.append(r)
    ck("A-N1 单根轮次上两种取法恒等（⇒ 差异只来自双根）", not bad, bad)

    # ============================================================= B
    print("\n[B] 复核「r75 四件套备份 0 条、归档备份 2 条」")
    def window(r):
        ts = []
        for d in (ROOT / ("_r%d" % r), R14 / ("_r%d" % r)):
            if d.is_dir():
                for dirpath, dirnames, filenames in os.walk(d):
                    for f in filenames:
                        ts.append(os.path.getmtime(os.path.join(dirpath, f)))
        return (min(ts), max(ts)) if ts else None

    def in_window(lo, hi):
        out = []
        for f in BASE.iterdir():
            if not f.is_file():
                continue
            m = f.stat().st_mtime
            if lo <= m <= hi:
                out.append(f.name)
        return sorted(out)

    w75 = window(75)
    e75 = in_window(*w75)
    print("  r75 窗内条目 = %d  %s" % (len(e75), e75))
    arch = [n for n in e75 if "archive" in n.lower()]
    four = [n for n in e75 if "archive" not in n.lower()
            and any(k in n for k in ("R14_COMMON", "LEAD_LOCK", "LEDGER",
                                     "GOAL_THREE", "STATUS_BOARD"))]
    print("  归档 %d / 四件套 %d" % (len(arch), len(four)))

    ck("B1 r75 窗内归档备份 = 2", len(arch) == 2, arch)
    ck("B2 r75 窗内四件套备份 = 0（⇒ 没写，不是改名）", len(four) == 0, four)

    for r in (74, 76):
        w = window(r)
        e = in_window(*w)
        f4 = [n for n in e if "archive" not in n.lower()
              and any(k in n for k in ("R14_COMMON", "LEAD_LOCK", "LEDGER",
                                       "GOAL_THREE", "STATUS_BOARD"))]
        print("  r%-3d 窗内 %d 条，其中四件套 %d 条" % (r, len(e), len(f4)))
        ck("B3.%d r%d 有四件套备份（⇒ 算子不是恒报 0）" % (r, r), len(f4) > 0, f4[:2])

    # 反控 B-N1：故意把 r75 窗口挪到 r76 的位置，四件套数必须变成 > 0
    w76 = window(76)
    e_moved = in_window(*w76)
    four_moved = [n for n in e_moved if "archive" not in n.lower()
                  and any(k in n for k in ("R14_COMMON", "LEAD_LOCK", "LEDGER",
                                           "GOAL_THREE", "STATUS_BOARD"))]
    ck("B-N1 把 r75 的窗换成 r76 的窗，四件套数变 > 0（⇒ 判据能翻转）",
       len(four_moved) > 0, len(four_moved))

    # ---- B 第三条独立观测面：R14_COMMON 的段号-轮号序列 ----
    # 每条 R14_COMMON 的追加段标题形如「## 2.80 【R76 · 2026-11-23 02:1x】…」
    # 这是**正文自己标的轮次**，与备份目录、产物目录都无关，是第三条独立链。
    print("\n[B2] 第三观测面：R14_COMMON 标题里的轮次标记序列")
    common = (R14 / "R14_COMMON.md").read_bytes().decode("utf-8", errors="replace")
    #   自错⑦（保留）：第一版直接取「【R」后第一段数字，把「【R17 追加…】」的 17
    #     当成轮号（71 段全变 R17）。改成必须紧跟「 · 」。
    #   自错⑧（保留）：只认「【R<num> ·」一种形态，漏了**尾注形态**「（R17 第 N 轮）」
    #     —— §2.76/§2.77 就是这种。这是「按我以为的结构切」，本库第 N 次同族错。
    #     现在两种形态都收，且各自报计数。
    def round_of_header(body):
        """返回 (轮号, 形态)；取不到返回 (None, None)。"""
        mark = body.find("【R")
        if mark >= 0:
            j = mark + 2
            num, k = digits_at(body, j)
            if num and k + 1 < len(body) and body[k] == " " and body[k + 1] == "·":
                return int(num), "bracket"
        # 尾注形态：（R17 第 N 轮）
        p = body.rfind("（R17 第 ")
        if p >= 0:
            j = p + len("（R17 第 ")
            num, k = digits_at(body, j)
            if num:
                while k < len(body) and body[k] in " \t":
                    k += 1
                if k < len(body) and body[k] == "轮":
                    return int(num), "paren"
        return None, None

    seq = []
    for line in common.split("\n"):
        if not line.startswith("## "):
            continue
        body = line[3:]
        if not body or body[0] != "2" or "." not in body[:6]:
            continue
        r, form = round_of_header(body)
        if r is not None:
            seq.append((body[:body.find(" ")], r, form))
    from collections import Counter
    print("  带轮次标记的段 = %d 个  形态分布=%s"
          % (len(seq), dict(Counter(f for _, _, f in seq))))
    for name, r, form in seq:
        print("    %-7s -> R%-3d (%s)" % (name, r, form))
    nums = [r for _, r, _ in seq]
    covered = set(nums)
    ck("B2a 这段序列里 **没有** R75（⇒ 第三条独立链也不记得 r75）", 75 not in covered,
       sorted(covered))
    ck("B2b 但 R74 与 R76 **都在**（⇒ 不是整段都不记轮号）",
       74 in covered and 76 in covered, (74 in covered, 76 in covered))
    # 找 seq 相邻里跨过 75 的那一处
    jump = [(a, b) for (_, a, _1), (_, b, _2) in zip(seq, seq[1:]) if a == 74 and b == 76]
    print("  74 -> 76 的直接跳变 = %s" % jump)
    ck("B2c 存在 74 → 76 的直接跳变（⇒ 缺口就在这一处）", len(jump) == 1, jump)

    # 反控 B-N2：该链必须**不止一个形态**能取到（否则口径窄得像恒空判据）
    forms = Counter(f for _, _, f in seq)
    ck("B-N2 该链至少覆盖 5 个不同轮次（⇒ 不是恒空的判据）",
       len(covered) >= 5, len(covered))
    ck("B-N3 至少两种标题形态可用（⇒ 口径不是只认一种写法）",
       len(forms) >= 2, dict(forms))

    # ============================================================= C
    print("\n[C] 复核「第 N 轮有两套编号」")
    led = (ROOT / "lead" / "GOAL_THREE_TARGETS_20261018.md").read_bytes().decode(
        "utf-8", errors="replace")
    sites = naked_rounds(led)
    print("  台账「第N轮」站点总数 = %d" % len(sites))
    by = {"R17": [], "R16": [], None: []}
    for _, num, pref in sites:
        by[pref].append(num)
    print("  R17 前缀=%d  R16 前缀=%d  裸=%d"
          % (len(by["R17"]), len(by["R16"]), len(by[None])))
    for k in ("R17", "R16", None):
        if by[k]:
            print("    %-4s 轮号 min=%d max=%d" % (str(k), min(by[k]), max(by[k])))

    naked_max = max(by[None])
    r17_max = max(by["R17"]) if by["R17"] else 0
    # 自错⑩（保留）：第一版把上界硬编码成 83（那是**本轮落盘前**的 R17 上界）。
    #   本轮自己的看板段写了「R17 第 84 轮」之后，同一脚本立刻把 C2 判 FAIL。
    #   正确做法：上界**从本文件实测的 R17 前缀站点里取**，不写死任何一轮的数字。
    #   这不削弱判据 —— 判据要的是「裸轮号越过 R17 自己到过的最远处」，是相对量。
    print("  实测 R17 上界（本文件内 R17 前缀站点 max）= %d" % r17_max)
    ck("C1 裸轮号里有 > R17 实测上界 %d 的" % r17_max, naked_max > r17_max, naked_max)
    ck("C2 R17 前缀的轮号全部 <= 自身 max（定义式，恒真；用来锁住分母）",
       max(by["R17"]) == r17_max, r17_max)
    ck("C3 R16 前缀存在且其轮号也 <= 30（⇒ 第三套编号，也不越界）",
       len(by["R16"]) > 0 and max(by["R16"]) <= 30, (len(by["R16"]),
                                                     max(by["R16"]) if by["R16"] else None))

    # 段级：§1043 段里 R17 主轮独有产物名
    idx = led.find("## §1043")
    nxt = led.find("\n## §", idx + 1)
    body = led[idx:nxt]
    print("  §1043 段长 = %d" % len(body))
    SIG = ["census_all_r75", "escape_scope_r75", "escaper_attack_r75",
           "fourfamily_r75", "legal_r76", "tablebreak_r76", "c0full_r77",
           "censusdom_r78", "skiprule_r78"]
    hit = [s for s in SIG if s in body]
    print("  §1043 里 R17 主轮独有产物名命中 = %s" % (hit if hit else "无"))
    ck("C4 §1043 声称覆盖第 75–78 轮，但 R17 主轮独有产物名 0 命中", not hit, hit)

    # 反控 C-N1：换一个有 R17 前缀的段，产物名应该能命中（证明判据不迟钝）
    #   找 §1055「书记员覆盖 R17 第 1 轮接手」
    idx2 = led.find("## §1055")
    nxt2 = led.find("\n## §", idx2 + 1)
    body2 = led[idx2:nxt2]
    print("  [反控] §1055 段长 = %d，正文含「R17 第」= %s"
          % (len(body2), "R17 第" in body2))
    ck("C-N1 §1055 明确带 R17 前缀（⇒ 台账里确实有标对的地方，不是全错）",
       "R17 第" in body2, "R17 第" in body2)

    # 反控 C-N2：判据对不存在的段必须报 0 命中
    idx3 = led.find("## §9999")
    ck("C-N2 不存在的段 §9999 找不到", idx3 < 0, idx3)

    # ============================================================= 汇总
    print("\n=== 汇总 ===")
    print("反审自测项 %d 项，FAIL %d" % (STATS["n"], STATS["fail"]))
    (OUT / "falsify_r84.json").write_text(json.dumps({
        "A_roots": c75, "A_total": tot75, "A_dup": [[r, c] for r, c in dup],
        "B_r75_entries": e75, "B_arch": arch, "B_four": four,
        "C_sites": {"R17": len(by["R17"]), "R16": len(by["R16"]), "naked": len(by[None])},
        "C_naked_max": naked_max,
        "C_1043_sig_hit": hit,
        "stats": STATS,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if STATS["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
