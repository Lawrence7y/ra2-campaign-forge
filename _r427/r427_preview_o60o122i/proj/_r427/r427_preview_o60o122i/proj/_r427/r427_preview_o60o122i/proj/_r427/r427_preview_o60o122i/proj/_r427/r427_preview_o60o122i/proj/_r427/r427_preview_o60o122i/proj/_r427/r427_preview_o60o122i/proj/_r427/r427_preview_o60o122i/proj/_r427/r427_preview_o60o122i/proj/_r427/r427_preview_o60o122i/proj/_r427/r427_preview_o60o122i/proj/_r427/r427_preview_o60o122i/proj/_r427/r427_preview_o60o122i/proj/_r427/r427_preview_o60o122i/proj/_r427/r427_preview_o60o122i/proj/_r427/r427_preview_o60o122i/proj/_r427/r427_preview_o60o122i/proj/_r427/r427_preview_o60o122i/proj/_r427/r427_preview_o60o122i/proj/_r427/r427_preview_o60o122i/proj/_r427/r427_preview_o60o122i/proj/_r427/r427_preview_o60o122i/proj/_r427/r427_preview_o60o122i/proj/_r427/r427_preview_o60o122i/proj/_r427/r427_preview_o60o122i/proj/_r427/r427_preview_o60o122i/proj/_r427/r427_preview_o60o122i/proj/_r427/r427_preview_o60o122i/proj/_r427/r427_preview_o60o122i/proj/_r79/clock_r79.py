#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79 · R74 §DB4「跨源旁证 34/36、无旁证 = 0x47C432 / 0x47C440」的时钟复算

为什么做这件事：R78 §DE10 刚刚成文「数必须带三件套（域 / 时钟 / 规则锚点）」。
R74 那个 34/36 只写了域和规则，没写时钟。本轮把它补上，并测一件事：
**btime 能不能当内容时钟**。

本算子测四段，互不依赖：
  A  规则与域逐字照抄 R74 M3，用 **btime** 当时钟          ⇒ 34/36 复现吗？
  B  同一规则域，用 **mtime** 当时钟（受约束文件用 R74 写入前备份顶替）⇒ 复现吗？
  C  B 的语料再整体移除五个「报告过这件事」的文件            ⇒ 剩几个有独立旁证？
  D  btime 为何不能当内容时钟：把文件内嵌的时间字面量解出来，与时钟比

规则锚点（与 R74 M3 逐字相同）：整个 token 出现，前后都不是字母或数字。
域（与 R74 M3 逐字相同）：六个根目录；跳过 R17_LEAD_BASELINE / __pycache__ / .git，
    跳过路径中含子串「斜杠下划线上 r」的目录，跳过 >20,000,000 字节的文件。

不修改任何既有文件。只写 _r79/。
"""
import io
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))       # .../ra2-campaign-forge/_r79
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
COMMON = os.path.join(R14, "R14_COMMON.md")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
ANCHOR = os.path.join(R14, "_r74", "forensic_nul_r74.log")      # R74 M3 产物落盘那一刻

# 五个「报告过这件事」的文件（R74 起逐轮把自己的结论写进去的就是这五个）
REPORT_FILES = {
    "lead/next_re_20261117_r14/R14_COMMON.md",
    "lead/LEAD_LOCK",
    "lead/GOAL_THREE_TARGETS_20261018.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md",
    "lead/next_re_20261117_r14/COMPACT_STATE.md",
}
# 四个受约束文件在 R74 写入前的逐字节备份（名字 004604 那批 = M3 之后、写入之前）
PRE_R74_BACKUP = {
    "lead/next_re_20261117_r14/R14_COMMON.md":
        "R74.before_R14_COMMON_\u00a72.79_20261123_004604.md",
    "lead/LEAD_LOCK": "R74.before_LEAD_LOCK_DB_20261123_004604.md",
    "lead/GOAL_THREE_TARGETS_20261018.md":
        "R74.before_LEDGER_\u00a71128_20261123_004604.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md":
        "R74.before_STATUS_BOARD_20261123_004604.md",
}
TARGETS = (b"0x47C432", b"0x47C440")

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def stat2(p, fmt):
    try:
        return int(subprocess.check_output(["stat", "-c", fmt, str(p)]).decode().strip() or 0)
    except subprocess.CalledProcessError:
        return 0


def btime(p):
    return stat2(p, "%W")


def mtime(p):
    return stat2(p, "%Y")


def is_round_dir(d):
    """R74 M3 原文规则：路径中含 斜杠+下划线+r 即跳过。"""
    return (os.sep + "_r") in d


def has_whole(data, cand):
    """整 token 出现；前后都不是 [0-9A-Za-z]。与 R74 的 re 表达式等价。"""
    n, i = len(cand), data.find(cand)
    while i != -1:
        pre = data[i - 1] if i > 0 else 0
        post = data[i + n] if i + n < len(data) else 0

        def free(b):
            return not (48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122)
        if free(pre) and free(post):
            return True
        i = data.find(cand, i + 1)
    return False


def build_corpus():
    out = []
    for root in ("lead", "re_atlas", "out", "docs", "ra2youli", "YRpp"):
        base = os.path.join(ROOT, root)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = [d for d in dns if d not in ("R17_LEAD_BASELINE", "__pycache__", ".git")]
            if is_round_dir(dp):
                continue
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 20_000_000:
                        continue
                    d = io.open(p, "rb").read()
                except Exception:
                    continue
                out.append((os.path.relpath(p, ROOT).replace(os.sep, "/"), p, d))
    return out


def candidates(raw):
    seen = []
    for m in re.finditer(rb"\x00", raw):
        i = m.start()
        t = re.match(rb"([0-9A-Za-z][0-9A-Za-z0-9]*)", raw[i + 1:i + 20])
        if t:
            c = ("0" + t.group(1).decode()).encode()
            if c not in seen:
                seen.append(c)
    return sorted(seen)


def count(cands, corpus, clock_name, clock, drop_report=False):
    res = {c: [] for c in cands}
    for rel, p, d in corpus:
        v = btime(p) if clock_name == "btime" else mtime(p)
        if v > clock:
            continue
        if drop_report and rel in REPORT_FILES:
            continue
        hit = [c for c in cands if has_whole(d, c)]
        if not hit and rel in PRE_R74_BACKUP and clock_name == "mtime":
            # 该文件在时钟 A 之后被改写过 ⇒ 用它写入前的逐字节备份顶替
            bd = io.open(os.path.join(BASE, PRE_R74_BACKUP[rel]), "rb").read()
            hit = [c for c in cands if has_whole(bd, c)]
        for c in hit:
            res[c].append(rel)
    return res


DATE_RE = re.compile(rb"20\d\d-\d\d-\d\d(?:[ T]\d\d:\d\d:\d\d)?")


def newest_embedded_date(data):
    best = b""
    for m in DATE_RE.finditer(data):
        if m.group(0) > best:
            best = m.group(0)
    return best


def main():
    print("=== R79 · R74「34/36」的时钟复算 + btime 可否当内容时钟 ===")

    clock_a = mtime(ANCHOR)
    clock_a_b = btime(ANCHOR)
    print("\n[时钟 A] 锚 = _r74/forensic_nul_r74.log")
    print("   mtime = %d (%s)" % (clock_a, time.strftime("%F %T", time.localtime(clock_a))))
    print("   btime = %d" % clock_a_b)
    check("时钟 A 非零且早于现在（否则时钟无锚）",
          clock_a > 1_700_000_000 and clock_a < time.time(), clock_a)
    check("锚文件 btime <= mtime（btime 是创建、mtime 是最后一次写入，方向必须一致）",
          clock_a_b <= clock_a, "%d vs %d" % (clock_a_b, clock_a))
    # 本轮自错：初版断言 btime == mtime，实测差 1830s（该日志在 _r74 里被写过两次：
    # forensic_nul_r74.log 与 forensic_run.log 同一内容两个时刻）⇒ 断言当场 FAIL。
    # 修法：时钟取 mtime（内容最后落盘那一刻），只断言方向。

    raw = io.open(COMMON, "rb").read()
    cands = candidates(raw)
    print("\n[候选值] 从 live R14_COMMON.md 的 0x00 站点重建 = %d 个" % len(cands))
    check("候选值数 = 36（与 R74 §DB4 的 distinct 值数一致）", len(cands) == 36, len(cands))

    print("\n[自测] 命中规则的边界（四条，含正控与负控）")
    check("正控：空格包围应命中", has_whole(b" a 0x47C432 b ", b"0x47C432"))
    check("负控：尾部多一个数字不应命中", not has_whole(b"0x47C4320", b"0x47C432"))
    check("负控：左侧字母挡住不应命中", not has_whole(b"x0x47C432", b"0x47C432"))
    check("负控：不存在的串必须 0 命中", not has_whole(b"hello world", b"0xDEADBEEF"))
    check("正控：BACKTICK 包住应命中（本库最常见形态）",
          has_whole(b"(`0x47C432` / `0x47C440`)", b"0x47C432"))

    corpus = build_corpus()
    print("\n[语料] 文件 %d ；字节 %d" % (len(corpus), sum(len(x[2]) for x in corpus)))

    # ---- A · btime 时钟
    print("\n=== A · btime 时钟（只收 btime <= 时钟 A） ===")
    wA = count(cands, corpus, "btime", clock_a)
    zA = [c.decode() for c in cands if not wA[c]]
    print("   有旁证 %d / %d ；无旁证 = %s" % (len(cands) - len(zA), len(cands), zA or "无"))
    check("A-1 btime 时钟下无旁证数 = 0（34/36 在这个时钟下复现不出来）", len(zA) == 0, zA)

    # ---- B · mtime 时钟 + 备份顶替
    print("\n=== B · mtime 时钟（受约束文件用 R74 写入前备份顶替） ===")
    wB = count(cands, corpus, "mtime", clock_a)
    zB = [c.decode() for c in cands if not wB[c]]
    print("   有旁证 %d / %d ；无旁证 = %s" % (len(cands) - len(zB), len(cands), zB or "无"))
    check("B-1 mtime 时钟下无旁证数 = 2（R74 的数在这个时钟下复现）", len(zB) == 2, zB)
    check("B-2 无旁证的两个就是 0x47C432 / 0x47C440",
          set(zB) == {c.decode() for c in TARGETS}, zB)

    # ---- C · 独立旁证
    print("\n=== C · 独立旁证（B 的语料再移除五个报告文件） ===")
    wC = count(cands, corpus, "mtime", clock_a, drop_report=True)
    zC = [c.decode() for c in cands if not wC[c]]
    print("   有独立旁证 %d / %d ；无独立旁证 = %s" % (len(cands) - len(zC), len(cands), zC or "无"))
    check("C-1 移除报告文件后无旁证集合不变（仍是那两个）",
          set(zC) == {c.decode() for c in TARGETS}, zC)

    # ---- C2 · 现在时钟下的独立旁证（这才是「现在还剩多少独立旁证」）
    # 自错记录：初版 C2 用「不设时钟上限」，实测 0x47C432 多出一个独立旁证 ——
    # 那是我本轮自己写的调度卡（_cards/R79-EXEC-1.md 里举例写了这个 token）。
    # 这正是 R76 §DC9④ 的自指膨胀、R78 §DE9③ 已踩过一次的同一格。
    # 修法：不写产物白名单（多写一张卡就翻红），改用独立时钟 B = _r77/c0full_r77.json 的 btime。
    CLOCK_B = btime(os.path.join(ROOT, "_r77", "c0full_r77.json"))
    print("\n=== C2 · 时钟 B = %d（_r77/c0full_r77.json 的 btime）+ 移除五个报告文件 ===" % CLOCK_B)
    check("时钟 B 非零且晚于时钟 A（否则边界无意义）",
          CLOCK_B > 1 and CLOCK_B > clock_a, "%d vs %d" % (CLOCK_B, clock_a))
    wC2 = {}
    for rel, p, d in corpus:
        if rel in REPORT_FILES or btime(p) > CLOCK_B:
            continue
        for c in cands:
            if has_whole(d, c):
                wC2.setdefault(c, []).append(rel)
    zC2 = [c.decode() for c in cands if c not in wC2]
    print("   有独立旁证 %d / %d ；无独立旁证 = %s" % (len(cands) - len(zC2), len(cands), zC2 or "无"))
    check("C2-1 时钟 B 下那两个候选值仍然 0 独立旁证",
          all(c not in wC2 for c in TARGETS), zC2)
    check("C2-2 本轮自己的产物被时钟 B 排除（不是靠白名单）",
          all(btime(os.path.join(HERE, f)) > CLOCK_B for f in os.listdir(HERE)),
          len(os.listdir(HERE)))

    # ---- D · btime 不是内容时钟（本轮唯一的新机制）
    # 自错记录：初版 D 拿「正文里含晚于时钟 A 的日期」当判据，实测抓出
    #   lead/GOAL_THREE_TARGETS_20261018.md 内嵌 2026-12-12T22:29:17 —— 那是**排期日**
    #   不是写入日（现在是 2026-11-23，那个日期在未来）⇒ 判据把计划日误当事件日。
    # 修法：不用日期字面量，改用**文件系统两个时钟互相打脸**这一可判据形态：
    #   btime <= A 却 mtime > A 的文件 = 在时钟 A 之后被就地改写过。
    #   btime 会把这些文件当成「A 时刻的旧内容」收进来，而它们的内容其实已经变了。
    print("\n=== D · btime 能否当内容时钟（就地改写型） ===")
    inplace = [(rel, btime(p), mtime(p)) for rel, p, d in corpus
               if btime(p) <= clock_a and mtime(p) > clock_a]
    newfile = [(rel, btime(p)) for rel, p, d in corpus if btime(p) > clock_a]
    print("   btime <= A 但 mtime > A（就地改写过）= %d 个" % len(inplace))
    for rel, bt, mt in inplace:
        print("      %s  btime %d  mtime %d" % (rel, bt, mt))
    print("   btime > A（时钟 A 之后新建）= %d 个" % len(newfile))
    check("D-1 至少一个文件 btime <= A 而 mtime > A（btime 与内容时钟会打脸）",
          len(inplace) >= 1, len(inplace))
    names = [x[0] for x in inplace]
    check("D-2 COMPACT_STATE.md 就在这批里（它的 btime 冻结在创建时刻）",
          "lead/next_re_20261117_r14/COMPACT_STATE.md" in names, names)
    cs = [x for x in inplace if x[0] == "lead/next_re_20261117_r14/COMPACT_STATE.md"]
    if cs:
        rel, bt, mt = cs[0]
        print("      COMPACT_STATE.md：btime %d <= A ; mtime %d > A ; 差 %d s" % (bt, mt, mt - bt))
        body = io.open(os.path.join(ROOT, rel), "rb").read()
        has78 = "### R78".encode("utf-8") in body
        print("      且正文里含 R78 段标记 = %s" % has78)
        check("D-3 它的正文里含 R78 段（内容确实晚于时钟 A，不只是 mtime 被碰）", has78)
        check("D-4 无任何 R74 写入前的备份可复原其内容（备份目录查无 COMPACT）",
              not any("COMPACT" in f.upper() for f in os.listdir(BASE)))
    # 反控：mtime 口径下同一个文件的判定必须与 btime 相反
    csp = os.path.join(R14, "COMPACT_STATE.md")
    check("反控 D-5 同一文件 btime 收而 mtime 不收（两口径判定相反，证明差别真实）",
          btime(csp) <= clock_a and mtime(csp) > clock_a,
          "%d / %d" % (btime(csp), mtime(csp)))
    # 反控：新建文件（本轮产物）两个时钟判定一致，说明差别只在「就地改写」这一型
    mine = os.path.join(HERE, "clock_r79.py")
    check("反控 D-6 本轮新建产物 btime 与 mtime 都 > A（两口径一致，不靠白名单排除）",
          btime(mine) > clock_a and mtime(mine) > clock_a,
          "%d / %d" % (btime(mine), mtime(mine)))

    # ---- E · R78 待办里那条「恢复后的副本里 4 处同址出现」
    print("\n=== E · 「恢复后副本里 4 处同址出现」这条待办 ===")
    fixed = raw.replace(b"\x00", b"0")
    sec279 = raw.find("## 2.79".encode("utf-8"))
    check("E-0 §2.79 段存在（R74 自己的报告段）", sec279 > 0, sec279)
    for name in TARGETS:
        n_live = raw.count(name)
        n_fix = fixed.count(name)
        pos = [m.start() for m in re.finditer(re.escape(name), fixed)]
        n_recon = sum(1 for i in pos if i + len(name) <= len(raw) and raw[i:i + len(name)] != name)
        inside = sum(1 for i in pos if i >= sec279)
        outside = len(pos) - inside
        print("   %s：live %d / 恢复后 %d ；其中由 0x00 重建成 %d ；落在 §2.79 内 %d ；§2.79 外 %d"
              % (name.decode(), n_live, n_fix, n_recon, inside, outside))
        check("E-1 %s 恢复后整文件 %d 处" % (name.decode(), 4), n_fix == 4, n_fix)
        check("E-2 %s 恰好 1 处由 0x00 重建（其余 3 处是 R74 自己写的报告）"
              % name.decode(), n_recon == 1, n_recon)
        check("E-3 %s 的 4 处里 3 处在 §2.79 内、1 处在段外（不是「全在报告段内」）"
              % name.decode(), inside == 3 and outside == 1, "%d/%d" % (inside, outside))

    # ---- F · CR 不变量对这条缺陷无感（复算 R74 M4）
    print("\n=== F · 复算 M4（CR / 字节数 / UTF-8） ===")
    check("F-1 字节数不变", len(fixed) == len(raw))
    check("F-2 CR 计数不变 = 1081", fixed.count(b"\r\n") == raw.count(b"\r\n") == 1081,
          fixed.count(b"\r\n"))
    ok = True
    for b in (raw, fixed):
        try:
            b.decode("utf-8")
        except UnicodeDecodeError:
            ok = False
    check("F-3 两侧都能严格 UTF-8 解码", ok)

    print("\n本轮自测：%d 项，失败 %d 项" % (ST["n"], ST["fail"]))
    res = {
        "clock_a_mtime": clock_a,
        "clock_a_btime": clock_a_b,
        "candidates": len(cands),
        "A_btime_have": len(cands) - len(zA), "A_btime_zero": zA,
        "B_mtime_have": len(cands) - len(zB), "B_mtime_zero": zB,
        "C_indep_have": len(cands) - len(zC), "C_indep_zero": zC,
        "C2_now_indep_zero": zC2,
        "D_inplace_rewritten": [x[0] for x in inplace],
        "D_new_after_clockA": len(newfile),
        "selftest": {"n": ST["n"], "fail": ST["fail"]},
    }
    io.open(os.path.join(HERE, "clock_r79.json"), "w", encoding="utf-8").write(
        json.dumps(res, ensure_ascii=False, indent=1))
    return 0 if ST["fail"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
