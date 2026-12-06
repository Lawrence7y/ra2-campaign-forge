#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79 · R74「34/36 跨源旁证、2 个无旁证」这个数在三种口径下的复算

为什么做这件事（R78 §DE10 三件套纪律的第一个真实应用）：
  R74 §DB4 写下的「跨源旁证 34/36，无旁证 = 0x47C432 / 0x47C440」是一个**数**。
  R78 刚成文的纪律要求：任何数必须带 域 / 时钟 / 规则锚点。
  这条数生于 R74 M3 那一刻（clock = _r74/forensic_nul_r74.log 的 btime）。
  而 R74 把自己的结论写进了四个受约束文件 —— 这些文件**就在 R74 自己的旁证语料里**。
  ⇒ 这个数可能**自指**：写下「无旁证」这个动作本身，就是给那两个候选值制造旁证的动作。

本算子测三件事，互不依赖：
  A. 时钟复现：语料限定 btime <= R74 M3 时钟，规则锚点与 R74 逐字相同 ⇒ 34/36 复现？
  B. 现在时钟：同一域同一规则，不设时钟 ⇒ 还是 34/36 吗？
  C. 独立旁证：把「报告这件事的文件」整体移出语料，只留 R74 之前的独立语料
     ⇒ 那两个候选值到底出现过几次？

规则锚点（与 R74 M3 逐字相同）：(?<![0-9A-Za-z])cand(?![0-9A-Za-z])，整体出现才计数。
域（与 R74 M3 逐字相同）：roots = lead / re_atlas / out / docs / ra2youli / YRpp；
    跳过路径中任一段以 _r 开头的目录、__pycache__、.git、R17_LEAD_BASELINE、>20MB 的文件。

不修改任何既有文件。只写 _r79/。
"""
import io
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))       # .../ra2-campaign-forge/_r79
ROOT = os.path.dirname(HERE)                             # .../ra2-campaign-forge
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
COMMON = os.path.join(R14, "R14_COMMON.md")
BASE = os.path.join(R14, "R17_LEAD_BASELINE")

# R74 M3 时钟：_r74/forensic_nul_r74.log 的 btime（M3 的输出落盘那一刻）
CLOCK_A_ANCHOR = os.path.join(R14, "_r74", "forensic_nul_r74.log")

# 报告过这件事的文件（= R74 起逐轮把自己的结论写进去的文件）
REPORT_FILES = {
    "lead/next_re_20261117_r14/R14_COMMON.md",
    "lead/LEAD_LOCK",
    "lead/GOAL_THREE_TARGETS_20261018.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md",
    "lead/next_re_20261117_r14/COMPACT_STATE.md",
}
# 前四个有 R74 写入前的逐字节备份（.bak 内容 = 时钟 A 时刻的文件内容）
PRE_R74_BACKUP = {
    "lead/next_re_20261117_r14/R14_COMMON.md":
        "R74.before_R14_COMMON_§2.79_20261123_004604.md",
    "lead/LEAD_LOCK": "R74.before_LEAD_LOCK_DB_20261123_004604.md",
    "lead/GOAL_THREE_TARGETS_20261018.md":
        "R74.before_LEDGER_§1128_20261123_004604.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md":
        "R74.before_STATUS_BOARD_20261123_004604.md",
}

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def btime(p):
    v = subprocess.check_output(["stat", "-c", "%W", str(p)]).decode().strip()
    return int(v) if v else 0


def seg_is_round(d):
    """R74 M3 的排除规则是 substring '/_r'；边界条件必须实测（见自测）。"""
    return (os.sep + "_r") in d


def build_corpus():
    """返回 [(rel, abs, btime, bytes)]，规则与 R74 M3 逐字相同。"""
    out = []
    for root in ("lead", "re_atlas", "out", "docs", "ra2youli", "YRpp"):
        base = os.path.join(ROOT, root)
        if not os.path.isdir(base):
            continue
        for dp, dns, fns in os.walk(base):
            dns[:] = [d for d in dns if d not in ("R17_LEAD_BASELINE", "__pycache__", ".git")]
            if seg_is_round(dp):
                continue
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 20_000_000:
                        continue
                    d = io.open(p, "rb").read()
                except Exception:
                    continue
                out.append((os.path.relpath(p, ROOT), p, btime(p), d))
    return out


def has_whole(data, cand):
    """规则锚点：整体出现（前后都不是字母数字）。与 R74 的 re 表达式等价。"""
    n = len(cand)
    i = data.find(cand)
    while i != -1:
        pre = data[i - 1] if i > 0 else 0
        post = data[i + n] if i + n < len(data) else 0
        okpre = not (48 <= pre <= 57 or 65 <= pre <= 90 or 97 <= pre <= 122)
        okpost = not (48 <= post <= 57 or 65 <= post <= 90 or 97 <= post <= 122)
        if okpre and okpost:
            return True
        i = data.find(cand, i + 1)
    return False


def candidates():
    raw = io.open(COMMON, "rb").read()
    seen = []
    for m in re.finditer(rb"\x00", raw):
        i = m.start()
        t = re.match(rb"([0-9A-Za-z][0-9A-Za-z0-9]*)", raw[i + 1:i + 20])
        if t:
            c = ("0" + t.group(1).decode()).encode()
            if c not in seen:
                seen.append(c)
    return sorted(seen), raw


def witness(cands, corpus, clock=None, drop_report=False, use_backup_for_report=False):
    """返回 {cand: [rel...]}"""
    res = {c: [] for c in cands}
    for rel, p, bt, d in corpus:
        if clock is not None and bt > clock:
            continue
        if drop_report and rel.replace(os.sep, "/") in REPORT_FILES:
            continue
        for c in cands:
            if has_whole(d, c):
                res[c].append(rel.replace(os.sep, "/"))
    if use_backup_for_report and clock is not None:
        # 四个受约束文件改用 R74 写入前的逐字节备份作为「时钟 A 时刻的内容」
        for rel, bk in PRE_R74_BACKUP.items():
            d = io.open(os.path.join(BASE, bk), "rb").read()
            for c in cands:
                if has_whole(d, c):
                    norm = rel.replace(os.sep, "/")
                    if norm not in res[c]:
                        res[c].append(norm)
    return res


def main():
    print("=== R79 · R74 M3「34/36 无旁证 2」在三种口径下的复算 ===")

    clock_a = btime(CLOCK_A_ANCHOR)
    print("\n[时钟] R74 M3 载荷 = %s" % CLOCK_A_ANCHOR)
    print("        clock A = %d" % clock_a)
    check("clock A 非零且早于现在（否则时钟没有锚）",
          clock_a > 1_700_000_000 and clock_a < __import__("time").time(), clock_a)

    cands, common_raw = candidates()
    print("\n[候选值] 从 live R14_COMMON.md 的 0x00 站点重建 = %d 个" % len(cands))
    check("候选值数 = 36（与 R74 §DB4 的 distinct 值数一致）", len(cands) == 36, len(cands))
    check("正控：0x2547C432 不应被整体规则命中（左边界被数字挡住）",
          not has_whole(b"x0x47C432", b"0x47C432"))
    check("正控：空格包围应命中", has_whole(b" a 0x47C432 b ", b"0x47C432"))
    check("反控：0x47C4320 不应命中（右边界被数字挡住）",
          not has_whole(b"0x47C4320", b"0x47C432"))
    check("反控：不存在的候选值必须 0 命中", not has_whole(b"hello", b"0xDEADBEEF"))

    corpus = build_corpus()
    print("\n[语料] 文件 = %d ；字节 = %d" % (len(corpus), sum(len(x[3]) for x in corpus)))

    # ---- A · 时钟 A（R74 那一刻）
    print("\n=== A · 时钟 A（语料限定 btime <= %d，四个受约束文件用 R74 写入前备份） ===" % clock_a)
    wA = witness(cands, corpus, clock=clock_a, use_backup_for_report=True)
    zA = [c.decode() for c in cands if not wA[c]]
    print("  有旁证 = %d / %d" % (len(cands) - len(zA), len(cands)))
    print("  无旁证 = %s" % (zA or "无"))
    check("A-1 时钟 A 下无旁证数 = 2（R74 的数可复现）", len(zA) == 2, zA)
    check("A-2 无旁证的两个就是 0x47C432 / 0x47C440",
          set(zA) == {"0x47C432", "0x47C440"}, zA)

    # ---- B · 现在时钟（不设时钟）
    print("\n=== B · 现在时钟（不设时钟上限，规则与域完全相同） ===")
    wB = witness(cands, corpus)
    zB = [c.decode() for c in cands if not wB[c]]
    print("  有旁证 = %d / %d ；无旁证 = %s" % (len(cands) - len(zB), len(cands), zB or "无"))
    check("B-1 现在时钟下无旁证数 = 0（34/36 已经不再是真值）", len(zB) == 0, zB)

    print("\n  两个候选值的旁证落点（现在时钟）：")
    for name in (b"0x47C432", b"0x47C440"):
        hits = wB[name]
        print("    %s -> %d 个文件" % (name.decode(), len(hits)))
        for h in hits:
            tag = "报告自己" if h in REPORT_FILES else "独立"
            print("        [%s] %s" % (tag, h))
        check("B-2 %s 的全部旁证都在报告这件事的 5 个文件里（自指）"
              % name.decode(), all(h in REPORT_FILES for h in hits), len(hits))

    # ---- C · 独立旁证（把报告文件整体移出语料，且只留 R74 之前的文件）
    print("\n=== C · 独立旁证（域内移除 5 个报告文件 + 时钟 A） ===")
    wC = witness(cands, corpus, clock=clock_a, drop_report=True)
    zC = [c.decode() for c in cands if not wC[c]]
    print("  有独立旁证 = %d / %d" % (len(cands) - len(zC), len(cands)))
    print("  无独立旁证 = %s" % (zC or "无"))
    check("C-1 独立语料下无旁证的是那两个", set(zC) == {"0x47C432", "0x47C440"}, zC)
    check("C-2 独立语料下其余 34 个都有旁证", len(zC) == 2)

    # 反控 1：把时钟拨到 R74 之前（_r74 目录创建前）
    t_dir = btime(os.path.join(R14, "_r74"))
    print("\n[反控 1] 时钟拨到 _r74 目录创建前 = %d" % t_dir)
    wD = witness(cands, corpus, clock=t_dir - 1, drop_report=True)
    zD = [c.decode() for c in cands if not wD[c]]
    print("  无旁证 = %d 个" % len(zD))
    check("反控 1 成立：拨前时钟后无旁证的集合只会变大或不变，且那两个仍在其中",
          set(zC) <= set(zD) and {"0x47C432", "0x47C440"} <= set(zD), len(zD))

    # 反控 2：把报告文件放回语料 ⇒ 那两个必须立刻获得旁证（自指的机制本身）
    print("\n[反控 2] 只把 5 个报告文件放回语料（不收独立语料）")
    wE = {c: [] for c in cands}
    for rel, p, bt, d in corpus:
        r = rel.replace(os.sep, "/")
        if r not in REPORT_FILES:
            continue
        for c in cands:
            if has_whole(d, c):
                wE[c].append(r)
    check("反控 2 成立：0x47C432 靠报告文件获得旁证", bool(wE[b"0x47C432"]), wE[b"0x47C432"])
    check("反控 2 成立：0x47C440 靠报告文件获得旁证", bool(wE[b"0x47C440"]), wE[b"0x47C440"])

    # ---- D · 「恢复后的副本里 4 处同址出现」这条断言
    print("\n=== D · R78 待办里那条「恢复后副本里 4 处同址出现」 ===")
    fixed = common_raw.replace(b"\x00", b"0")
    for name in (b"0x47C432", b"0x47C440"):
        n_live = common_raw.count(name)
        n_fix = fixed.count(name)
        print("  %s：live %d 处 / 恢复后 %d 处" % (name.decode(), n_live, n_fix))
        check("D-1 %s 恢复后整文件出现 4 次" % name.decode(), n_fix == 4, n_fix)
        check("D-2 %s live 里 3 次（第 4 次被 0x00 吃掉首位）" % name.decode(), n_live == 3, n_live)
        # 那 4 处里，有几处落在 §2.79（R74 自己写的报告段）之内
        start = common_raw.find("## 2.79".encode("utf-8"))
        inside = sum(1 for m in re.finditer(re.escape(name), fixed) if m.start() >= start)
        print("        其中落在 §2.79（R74 报告段）内 = %d 处" % inside)
        check("D-3 %s 的 4 处全部落在 R74 报告段内（自指）" % name.decode(),
              inside == 4 and start > 0, inside)

    # ---- E · M4 影响面复算（CR 对这条缺陷无感）必须仍然成立
    print("\n=== E · 复算 M4（CR / 字节数 / UTF-8 对这条缺陷无感） ===")
    check("E-1 字节数不变", len(fixed) == len(common_raw))
    check("E-2 CR 计数不变 = 1081", fixed.count(b"\r\n") == common_raw.count(b"\r\n") == 1081,
          fixed.count(b"\r\n"))
    ok = True
    for b in (common_raw, fixed):
        try:
            b.decode("utf-8")
        except UnicodeDecodeError:
            ok = False
    check("E-3 两侧都能严格 UTF-8 解码（0x00 是合法码位）", ok)

    print("\n本轮自测：%d 项，失败 %d 项" % (ST["n"], ST["fail"]))
    res = {
        "clock_a": clock_a,
        "candidates": len(cands),
        "A_zero": zA,
        "A_have": len(cands) - len(zA),
        "B_zero": zB,
        "B_have": len(cands) - len(zB),
        "C_zero": zC,
        "C_have": len(cands) - len(zC),
        "witness_B": {c.decode(): wB[c] for c in cands if c in (b"0x47C432", b"0x47C440")},
        "selftest": {"n": ST["n"], "fail": ST["fail"]},
    }
    io.open(os.path.join(HERE, "witness_clock_r79.json"), "w", encoding="utf-8").write(
        json.dumps(res, ensure_ascii=False, indent=1))
    return 0 if ST["fail"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
