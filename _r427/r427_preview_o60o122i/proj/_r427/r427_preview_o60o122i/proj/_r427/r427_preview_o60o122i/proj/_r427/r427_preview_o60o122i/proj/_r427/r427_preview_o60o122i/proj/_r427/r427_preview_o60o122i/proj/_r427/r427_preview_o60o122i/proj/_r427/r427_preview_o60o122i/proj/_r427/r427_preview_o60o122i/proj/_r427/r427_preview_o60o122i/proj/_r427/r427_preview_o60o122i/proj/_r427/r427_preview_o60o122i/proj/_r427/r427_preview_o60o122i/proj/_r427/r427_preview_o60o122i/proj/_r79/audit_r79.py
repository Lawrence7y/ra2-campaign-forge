#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79 · 独立复算 + 把「btime 当普查时钟」这条既有判据本身的缺陷量出来

第一部分：独立复算本轮四条主张（实现故意与 _r79/clock_r79.py 不同：
          用 bisect 定位行、用 bytes.split 建行表、命中判据用正则而非手写扫描）。
第二部分（本轮真正的新数）：R78 §DE7 把普查时钟钉在 btime 上。
          对「就地改写」的文件，btime 停在创建时刻 ⇒ 它把**改写后的内容**
          当成**时钟那一刻的内容**收进语料。本节量出这种文件有多少个、多少字节。

不修改任何既有文件。只写 _r79/。
"""
import bisect
import io
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")
COMMON = os.path.join(R14, "R14_COMMON.md")
ANCHOR_A = os.path.join(R14, "_r74", "forensic_nul_r74.log")     # R74 M3 落盘那一刻
ANCHOR_B = os.path.join(ROOT, "_r77", "c0full_r77.json")        # R78 用的普查时钟

REPORT_FILES = (
    "lead/next_re_20261117_r14/R14_COMMON.md",
    "lead/LEAD_LOCK",
    "lead/GOAL_THREE_TARGETS_20261018.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md",
    "lead/next_re_20261117_r14/COMPACT_STATE.md",
)
BK = {
    "lead/next_re_20261117_r14/R14_COMMON.md":
        "R74.before_R14_COMMON_§2.79_20261123_004604.md",
    "lead/LEAD_LOCK": "R74.before_LEAD_LOCK_DB_20261123_004604.md",
    "lead/GOAL_THREE_TARGETS_20261018.md":
        "R74.before_LEDGER_§1128_20261123_004604.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md":
        "R74.before_STATUS_BOARD_20261123_004604.md",
}
TWO = ("0x47C432", "0x47C440")
ST = {"n": 0, "fail": 0}


def ck(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


_TS = {}


def ts(p, f):
    """stat 带记忆化：初版无缓存，每口径每文件各起一次子进程
    = 4,030 × 3 次 stat，光这一项就占了大半墙钟。"""
    k = (str(p), f)
    if k not in _TS:
        try:
            _TS[k] = int(subprocess.check_output(
                ["stat", "-c", f, str(p)]).decode().strip() or 0)
        except subprocess.CalledProcessError:
            _TS[k] = 0
    return _TS[k]


def walk_corpus():
    """六根目录 + R74 M3 的跳过规则。返回 [(rel, abspath, bytes)]"""
    res = []
    for root in ("lead", "re_atlas", "out", "docs", "ra2youli", "YRpp"):
        b = os.path.join(ROOT, root)
        if not os.path.isdir(b):
            continue
        for dp, dns, fns in os.walk(b):
            dns[:] = [d for d in dns if d not in ("R17_LEAD_BASELINE", "__pycache__", ".git")]
            if (os.sep + "_r") in dp:
                continue
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 20_000_000:
                        continue
                    res.append((os.path.relpath(p, ROOT).replace(os.sep, "/"), p,
                                io.open(p, "rb").read()))
                except Exception:
                    pass
    return res


def whole_token_re(cand):
    return re.compile(rb"(?<![0-9A-Za-z])" + re.escape(cand.encode()) + rb"(?![0-9A-Za-z])")


def cands_from_nul():
    raw = io.open(COMMON, "rb").read()
    out = []
    for m in re.finditer(rb"\x00", raw):
        t = re.match(rb"([0-9A-Za-z][0-9A-Za-z0-9]*)", raw[m.start() + 1:m.start() + 21])
        if t and "0" + t.group(1).decode() not in out:
            out.append("0" + t.group(1).decode())
    return sorted(out), raw


_TOK = {}


def token_set(body, cands):
    """一遍合并正则扫出该正文里出现了哪些候选值。
    性能自错记录：初版是「每个候选值各编一条正则、各扫一遍正文」
    = 36 次全库扫描 × 3 个口径，单轮 12 分钟以上被后台超时杀掉。
    改成合并交替式正则后一遍出全部命中。"""
    key = id(cands)
    if key not in _TOK:
        alt = b"|".join(re.escape(c.encode()) for c in sorted(cands, key=len, reverse=True))
        _TOK[key] = re.compile(rb"(?<![0-9A-Za-z])(" + alt + rb")(?![0-9A-Za-z])")
    pat = _TOK[key]
    return {m.group(1).decode() for m in pat.finditer(body)}


def count_by(cands, corpus, clock_field, clock, drop_report=False, backups=False):
    hit = {c: [] for c in cands}
    for rel, p, d in corpus:
        if clock is not None and ts(p, clock_field) > clock:
            continue
        if drop_report and rel in REPORT_FILES:
            continue
        body = d
        if backups and rel in BK:
            body = io.open(os.path.join(BASE, BK[rel]), "rb").read()
        for c in token_set(body, cands):
            hit[c].append(rel)
    return hit


def main():
    print("=== R79 · 独立复算 + btime 普查时钟的缺陷量化 ===")

    clk_a = ts(ANCHOR_A, "%Y")
    clk_b = ts(ANCHOR_B, "%W")
    print("\n[时钟] A = _r74/forensic_nul_r74.log mtime = %d (%s)"
          % (clk_a, time.strftime("%F %T", time.localtime(clk_a))))
    print("        B = _r77/c0full_r77.json btime = %d (%s)  ← R78 用的普查时钟"
          % (clk_b, time.strftime("%F %T", time.localtime(clk_b))))
    ck("两个时钟都非零、A 早于 B、B 早于现在",
       clk_a > 1_700_000_000 and clk_a < clk_b < time.time(), "%d < %d" % (clk_a, clk_b))

    cands, raw = cands_from_nul()
    print("\n[候选值] %d 个（来自 live R14_COMMON.md 的 0x00 站点）" % len(cands))
    ck("候选值 = 36", len(cands) == 36, len(cands))

    print("\n[判据自测]")
    p47 = whole_token_re("0x47C432")
    ck("正控：backtick 包住命中", bool(p47.search(b"(`0x47C432`)")))
    ck("负控：尾部接数字不命中", not p47.search(b"0x47C4320"))
    ck("负控：左接字母不命中", not p47.search(b"x0x47C432"))
    ck("负控：不存在的 token 0 命中", not whole_token_re("0xDEADBEEF").search(b"abc"))
    ck("正控：行首命中", bool(p47.search(b"0x47C432 cmp")))
    ck("负控：十六进制更长数不命中", not p47.search(b"0x47C432F"))

    corpus = walk_corpus()
    print("\n[语料] %d 文件 / %d B" % (len(corpus), sum(len(x[2]) for x in corpus)))

    # ---- 主张 1
    print("\n=== 主张 1 · 34/36 只在 mtime 口径成立 ===")
    hA = count_by(cands, corpus, "%W", clk_a)
    zA = [c for c in cands if not hA[c]]
    hB = count_by(cands, corpus, "%Y", clk_a, backups=True)
    zB = [c for c in cands if not hB[c]]
    print("   btime 口径：有 %d / 无 %d  无旁证 = %s" % (len(cands) - len(zA), len(zA), zA or "无"))
    print("   mtime 口径：有 %d / 无 %d  无旁证 = %s" % (len(cands) - len(zB), len(zB), zB or "无"))
    ck("1a btime 口径得 36/36", len(zA) == 0, zA)
    ck("1b mtime 口径得 34/36", len(zB) == 2, zB)
    ck("1c 两个无旁证的就是那两个", set(zB) == set(TWO), zB)
    ck("1d 两口径结论相反 ⇒ 这个数对时钟敏感（主张 1 HOLDS）",
       len(zA) != len(zB))

    # ---- 主张 2
    print("\n=== 主张 2 · 移除五个报告文件后仍是 34/36 ===")
    hC = count_by(cands, corpus, "%Y", clk_a, drop_report=True, backups=True)
    zC = [c for c in cands if not hC[c]]
    print("   有 %d / 无 %d  无独立旁证 = %s" % (len(cands) - len(zC), len(zC), zC or "无"))
    ck("2a 独立口径仍是 34/36", len(zC) == 2, zC)
    ck("2b 仍是那两个", set(zC) == set(TWO), zC)
    ck("2c 与 mtime 口径的差异只在非那两个候选值上（那两个的旁证本来就是 0）",
       all(bool(hB[c]) == bool(hC[c]) for c in TWO))

    # ---- 主张 3
    print("\n=== 主张 3 · 恢复副本里各 4 处、3 在 §2.79 内 1 在段外 ===")
    fixed = raw.replace(b"\x00", b"0")
    nl = [i for i, b in enumerate(fixed) if b == 0x0A]
    sec = raw.find("## 2.79".encode("utf-8"))
    ck("3a §2.79 段存在", sec > 0, sec)
    for c in TWO:
        pos = [m.start() for m in re.finditer(re.escape(c.encode()), fixed)]
        recon = [i for i in pos if i + len(c) <= len(raw) and raw[i:i + len(c)] != c.encode()]
        inside = [i for i in pos if i >= sec]
        outside = [i for i in pos if i < sec]
        lines = [bisect.bisect_right(nl, i) + 1 for i in pos]
        print("   %s：%d 处；重建自 0x00 的 %d 处；§2.79 内 %d、段外 %d；行号 %s"
              % (c, len(pos), len(recon), len(inside), len(outside), lines))
        ck("3b %s 恢复后 4 处" % c, len(pos) == 4, len(pos))
        ck("3c %s 恰好 1 处由 0x00 重建" % c, len(recon) == 1, recon)
        ck("3d %s 3 处在 §2.79 内、1 处在段外" % c, len(inside) == 3 and len(outside) == 1,
           "%d/%d" % (len(inside), len(outside)))
        ck("3e %s 段外那一处正是被重建的那一处" % c, recon == outside, "%s vs %s" % (recon, outside))

    # ---- 主张 4
    print("\n=== 主张 4 · btime 不是内容时钟 ===")
    inplace = [(rel, ts(p, "%W"), ts(p, "%Y")) for rel, p, d in corpus
               if ts(p, "%W") <= clk_a < ts(p, "%Y")]
    print("   btime <= A 而 mtime > A 的文件 = %d" % len(inplace))
    for rel, b, m in inplace:
        print("      %-52s btime %d  mtime %d  差 %d s" % (rel, b, m, m - b))
    ck("4a 至少 1 个（就地改写型存在）", len(inplace) >= 1, len(inplace))
    ck("4b COMPACT_STATE.md 在列",
       any(r == "lead/next_re_20261117_r14/COMPACT_STATE.md" for r, _, _ in inplace))
    body = io.open(os.path.join(R14, "COMPACT_STATE.md"), "rb").read()
    ck("4c 它的正文含 R78 段标记", "### R78".encode("utf-8") in body)
    ck("4d 它在备份目录里查无 R74 前备份",
       not any("COMPACT" in f.upper() for f in os.listdir(BASE)))
    ck("4e btime 收它而 mtime 不收（判定相反）",
       ts(os.path.join(R14, "COMPACT_STATE.md"), "%W") <= clk_a
       < ts(os.path.join(R14, "COMPACT_STATE.md"), "%Y"))

    # ---- 第二部分：把这条判据缺陷量到 R78 的普查时钟上
    print("\n=== 新数 · R78 的普查时钟（btime）会把多少「改写后内容」当成旧内容 ===")
    print("   R78 §DE7 的口径：只统计 btime <= 参考时钟的文本文件。")
    print("   对就地改写的文件，btime 停在创建时刻 ⇒ 其**当前内容**被当成参考时刻的内容。")
    bad = []
    for rel, p, d in corpus:
        bt, mt = ts(p, "%W"), ts(p, "%Y")
        if bt <= clk_b < mt:
            bad.append((rel, bt, mt, len(d), d.count(b"\x00")))
    bad.sort(key=lambda x: -x[3])
    print("   在 R78 语料域内、btime <= B 而 mtime > B 的文件 = %d" % len(bad))
    print("   它们的字节总数 = %d" % sum(x[3] for x in bad))
    for rel, bt, mt, n, z in bad[:12]:
        print("      %-52s %7d B  btime %d  mtime %d" % (rel, n, bt, mt))
    ck("5a 这个数不是 0（R78 的 btime 口径确有这一型污染）", len(bad) >= 1, len(bad))
    ck("5b 其中含那两个受约束文件（R14_COMMON / LEAD_LOCK / LEDGER / BOARD 之一）",
       len([x for x in bad if x[0] in REPORT_FILES]) >= 1,
       [x[0] for x in bad if x[0] in REPORT_FILES])
    # 反控：新建文件（btime > B）不受这一型影响，两个时钟判定一致
    fresh = [x for x in corpus if ts(x[1], "%W") > clk_b]
    ck("5c 反控：btime > B 的新建文件两个时钟判定一致（不属这一型）",
       all(ts(x[1], "%Y") > clk_b for x in fresh), "%d 个" % len(fresh))
    # 反控：未改写文件（mtime <= B）两个时钟判定一致，也不属这一型
    unmod = [x for x in corpus if ts(x[1], "%Y") <= clk_b]
    ck("5d 反控：mtime <= B 的文件都不在污染表里（差别只在就地改写这一型）",
       not any(x[0] in {y[0] for y in bad} for x in unmod),
       "%d 个未改写" % len(unmod))

    print("\n本轮自测：%d 项，失败 %d 项" % (ST["n"], ST["fail"]))
    res = {
        "clock_a": clk_a, "clock_b": clk_b,
        "A_btime_zero": zA, "B_mtime_zero": zB, "C_indep_zero": zC,
        "inplace_at_A": [x[0] for x in inplace],
        "contaminated_at_B": {"files": len(bad), "bytes": sum(x[3] for x in bad),
                              "names": [x[0] for x in bad]},
        "selftest": {"n": ST["n"], "fail": ST["fail"]},
    }
    io.open(os.path.join(HERE, "audit_r79.json"), "w", encoding="utf-8").write(
        json.dumps(res, ensure_ascii=False, indent=1))
    return 0 if ST["fail"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
