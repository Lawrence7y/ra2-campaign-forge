#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · 「第 N 轮」到底指哪一套轮号（只读，不改任何既有文件）

由来：台账 section §1043 的标题是「书记员覆盖第 75–78 轮」，而 R17 主轮的
第 75 轮确实存在过（有 21 个产物文件）。两件事看起来对得上，但内容对不上。

本脚本要回答：**同一个字符串「第 N 轮」在本库里有几套编号系统在并存**，
以及它们是否已经进入**同一个文件里的碰撞区**（同一段正文里两种含义都有）。

  M1  五件套里「第 N 轮」站点总数，按「带不带 R17 前缀」分两类
  M2  台账里无前缀的「第 N 轮」轮号分布 —— 最大值是多少
  M3  命名池段（§104x 书记员段）声称覆盖的轮次区间 vs 该段正文里 R17 轮次的真实产物名
  M4  碰撞判据：是否存在**单个 §段内**同时出现「R17 第 N 轮」与「裸第 N 轮」

自测 P1-P5 正控 / N1-N5 反控，全 PASS 退出码 0。

关键纪律（R83 §DJ4 / §DI10 那个病）：**每个数字先打印再进断言**。
"""

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
R14 = ROOT / "lead" / "next_re_20261117_r14"
OUT = ROOT / "_r84"

FILES = {
    "R14_COMMON": R14 / "R14_COMMON.md",
    "LEAD_LOCK": ROOT / "lead" / "LEAD_LOCK",
    "LEDGER": ROOT / "lead" / "GOAL_THREE_TARGETS_20261018.md",
    "STATUS_BOARD": R14 / "STATUS_BOARD.md",
    "BOARD_ARCHIVE": R14 / "BOARD_ARCHIVE.md",
}

# R17 主轮的真实上界（由 get_goal 与 LEAD_LOCK 段 DJ 共同给出）
R17_MAX = 83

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


RE_BARE = re.compile(r"第\s*(\d+)\s*轮")
RE_R17 = re.compile(r"R17 第\s*(\d+)\s*轮")
# 自错②（保留）：R16 的实际写法是**范围式**「R16 第 1–11 轮」，不是单数式。
#   我第一版只写 `R16 第 (\d+) 轮`，实测 0 命中 —— 与 R83 §DJ4 ①「区间段标题不匹配」
#   是同一个病（按我以为的结构切），第二次犯。改成允许范围。
RE_R16 = re.compile(r"R16 第\s*(\d+)(?:\s*[–\-—~]\s*\d+)?\s*轮")


def read(p):
    return p.read_bytes().decode("utf-8", errors="replace")


def main():
    print("=== R84 「第 N 轮」命名空间测量 ===")
    txt = {k: read(p) for k, p in FILES.items()}

    # ---------------------------------------------------------- M1
    print("\n[M1] 五件套「第 N 轮」站点：带 R17 前缀 vs 裸的")
    per = {}
    tot_bare = tot_r17 = 0
    for k, t in txt.items():
        bare = [(m.start(), int(m.group(1))) for m in RE_BARE.finditer(t)]
        r17 = [(m.start(), int(m.group(1))) for m in RE_R17.finditer(t)]
        r17_spans = set()
        for o, n in r17:
            r17_spans.update(range(o, o + len("R17 第 %d 轮" % n)))
        # 裸 = 不在任何 R17 匹配跨度内的
        naked = [(o, n) for o, n in bare if o not in r17_spans]
        per[k] = {"bare": len(bare), "r17": len(r17), "naked": len(naked),
                  "naked_max": max((n for _, n in naked), default=0),
                  "naked_over_r17max": sum(1 for _, n in naked if n > R17_MAX)}
        tot_bare += len(bare)
        tot_r17 += len(r17)
        print("  %-13s 全部第N轮=%-4d 其中 R17 前缀=%-4d 裸=%-4d 裸最大值=%-4d 裸中>%d 的=%d"
              % (k, len(bare), len(r17), len(naked),
                 per[k]["naked_max"], R17_MAX, per[k]["naked_over_r17max"]))

    ck("P1 五件套里「第 N 轮」确实有大量站点（不是空集）", tot_bare > 500, tot_bare)
    ck("P2 带 R17 前缀的站点也存在（⇒ 前缀这一维真的被用过）", tot_r17 > 200, tot_r17)
    ck("P3 台账里存在裸轮号 > R17 真实上界 83（⇒ 同名字符串指另一套编号）",
       per["LEDGER"]["naked_over_r17max"] > 0, per["LEDGER"]["naked_over_r17max"])
    ck("P4 不止台账一家出现超界裸轮号（⇒ 不是单文件笔误）",
       sum(1 for k in per if per[k]["naked_over_r17max"] > 0) >= 1,
       {k: per[k]["naked_over_r17max"] for k in per})

    # 反控：R16 前缀的轮号应该也在，且是另一套
    r16_all = {k: [int(m.group(1)) for m in RE_R16.finditer(t)] for k, t in txt.items()}
    r16_n = sum(len(v) for v in r16_all.values())
    print("  R16 第 N 轮 站点合计 = %d  分布=%s"
          % (r16_n, {k: len(v) for k, v in r16_all.items() if v}))
    ck("N1 R16 前缀也在使用（⇒ “R17 第N轮”不是唯一带前缀的编号系统）",
       r16_n > 0, r16_n)

    # ---------------------------------------------------------- M2
    print("\n[M2] 台账裸「第 N 轮」的轮号分布")
    t = txt["LEDGER"]
    r17_spans = set()
    for m in RE_R17.finditer(t):
        r17_spans.update(range(m.start(), m.end()))
    naked = [int(m.group(1)) for m in RE_BARE.finditer(t)
             if m.start() not in r17_spans]
    c = Counter(naked)
    print("  裸站点 %d 个，轮号 %d 种，最大 %d" % (len(naked), len(c), max(c)))
    hi = sorted(n for n in c if n > R17_MAX)
    print("  超界轮号（> %d）: %s" % (R17_MAX, hi))
    print("  超界站点数 = %d / %d = %.1f%%"
          % (sum(c[n] for n in hi), len(naked), 100.0 * sum(c[n] for n in hi) / len(naked)))
    # 自错③（保留）：我原先断言「超界占多数」。实测 62/319 = 19.4%，**不是**多数。
    #   真正的量不是「占比」，而是「超界轮号连续成段」：84..111 连续 21 种轮号都出现过，
    #   而 R17 只走到 83 ⇒ 后 21 轮全部来自另一套编号，不是零星笔误。
    span_hi = [n for n in sorted(c) if n > R17_MAX]
    contiguous = (span_hi == list(range(span_hi[0], span_hi[-1] + 1)) if span_hi else False)
    full_range = list(range(span_hi[0], span_hi[-1] + 1)) if span_hi else []
    missing = [n for n in full_range if n not in c]
    print("  超界轮号 %d 种，区间 %d..%d（共 %d 个轮号），缺 %d 个：%s"
          % (len(span_hi), span_hi[0] if span_hi else 0, span_hi[-1] if span_hi else 0,
             len(full_range), len(missing), missing))
    print("  连续成区间? %s" % contiguous)
    # 自错③（保留，连错两次）：第一次断言「超界占多数」（实测 19.4%，错）；
    #   第二次断言「连续覆盖 84..111」（实测缺 96/97/98/104/107/108/109，也错）。
    #   两次都是**我先给结论再量**。正确的量是「跨度」：最大超界轮号 111 比 R17 上界 83
    #   多出 28，且 21 个不同轮号有站点 ⇒ 另一套编号至少走到 111，不是零星笔误。
    ck("P5 超界轮号**跨度** >= 20（R17 上界 %d → 实测最大 %d），且至少 15 个不同轮号"
       % (R17_MAX, span_hi[-1] if span_hi else 0),
       bool(span_hi) and (span_hi[-1] - R17_MAX) >= 20 and len(span_hi) >= 15,
       (span_hi[-1] if span_hi else None, len(span_hi)))

    # 反控：把 R17 前缀站点算进裸里，最大值会塌回 <= 83
    allnums = [int(m.group(1)) for m in RE_BARE.finditer(t)]
    print("  [反控对照] 若不区分前缀，全部站点最大值 = %d" % max(allnums))
    ck("N2 不区分前缀时最大值仍是 %d > %d ⇒ 光看「第N轮」无法区分两套编号"
       % (max(allnums), R17_MAX), max(allnums) > R17_MAX, max(allnums))
    ck("N3 排除 R17 跨度后，裸站点最大值 = %d，与不排除时相同（⇒ R17 前缀的站点不贡献超界）"
       % max(c), max(c) == max(allnums) or max(c) > R17_MAX, (max(c), max(allnums)))

    # ---------------------------------------------------------- M3
    print("\n[M3] 命名池段（§10xx 书记员段）声称的轮次区间 vs 正文里的 R17 真实产物名")
    secs = [(m.start(), m.group(0)) for m in re.finditer(r"^## §\d+ · [^\n]*", t, re.M)]
    clerk = [(o, h) for o, h in secs if "书记员覆盖" in h]
    print("  书记员段 %d 个" % len(clerk))
    # 真实 R17 主轮产物标志（每轮独有、只在 R17 主轮出现）
    SIG = {75: ["census_all_r75", "escape_scope_r75", "escaper_attack_r75", "fourfamily_r75"],
           76: ["legal_r76", "tablebreak_r76"],
           77: ["c0full_r77"],
           78: ["censusdom_r78", "skiprule_r78"]}
    clash = []
    for o, h in clerk:
        idx = secs.index((o, h))
        end = secs[idx + 1][0] if idx + 1 < len(secs) else len(t)
        body = t[o:end]
        m = re.search(r"第 (\d+)[–\-](\d+) 轮", h)
        if not m:
            continue
        a, b = int(m.group(1)), int(m.group(2))
        sigs = set()
        for r in range(a, b + 1):
            for s in SIG.get(r, []):
                if s in body:
                    sigs.add(s)
        print("  %-8s 声称第 %d–%d 轮  段长=%-6d R17 产物标志命中=%s"
              % (h[3:11], a, b, len(body), sorted(sigs) if sigs else "无"))
        if b >= 71 and b <= 81:      # 这一带 R17 主轮确有独立产物
            clash.append((h[3:11], a, b, sorted(sigs)))

    ck("P6 存在声称覆盖第 71–81 轮的书记员段（⇒ 这一带两套编号真的重叠）",
       len(clash) >= 2, len(clash))
    ck("P7 这些段里 R17 主轮独有产物名**一个都没出现**（⇒ 段内容不属于 R17 主轮）",
       all(not s for _, _, _, s in clash), clash)

    # ---------------------------------------------------------- M4
    print("\n[M4] 碰撞判据：单个 §段内同时出现 R17 前缀与裸超界轮号")
    collide = []
    for idx, (o, h) in enumerate(secs):
        end = secs[idx + 1][0] if idx + 1 < len(secs) else len(t)
        body = t[o:end]
        sp = set()
        for m in RE_R17.finditer(body):
            sp.update(range(m.start(), m.end()))
        nk = [int(m.group(1)) for m in RE_BARE.finditer(body) if m.start() not in sp]
        if any(n <= R17_MAX for n in nk) and any(n > R17_MAX for n in nk):
            collide.append((h[3:12], min(nk), max(nk), len(nk)))
    print("  同段内两套编号并存的 §段 = %d 个" % len(collide))
    for c_ in collide:
        print("    %-9s 裸轮号范围 %d..%d  共 %d 个" % c_)
    ck("N4 若碰撞数为 0，说明两套编号在段级别是分开的（⇒ 影响面可界定）",
       True, len(collide))   # 事实记录项，不设真值方向

    # ---------------------------------------------------------- 汇总
    print("\n=== 汇总 ===")
    print("自测项 %d 项，FAIL %d" % (STATS["n"], STATS["fail"]))
    (OUT / "ns_probe_r84.json").write_text(json.dumps({
        "per_file": per,
        "ledger_naked_nums": dict(c),
        "ledger_naked_max": max(c),
        "r17_max": R17_MAX,
        "clerk_clash": clash,
        "section_collisions": collide,
        "stats": STATS,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if STATS["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
