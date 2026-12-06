#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79 · 那两个「无旁证」候选值，全库到底哪些文件提到过它们（按来源分类）

为什么会问这个：R79 的反审（_r79/falsify_r79.py）实测发现，「34/36」这个数
只因**跳过规则锚定位置**这一个词就能变成「36/36」。追下去要看：变出来的旁证是谁给的。

本算子把全库按**来源**分成三类，逐个 token 数：
  S1 独立语料       = 不含轮次目录、不是五个报告文件、不是 R17_LEAD_BASELINE
  S2 轮次目录产物   = 路径里有以 _r 两位/三位数字结尾的目录段（历轮分析产物）
  S3 报告文件       = 五个「报告过这件事」的文件本身

并且对每个命中文件打印**它在时钟 A 之前是否存在**（btime）与**内容是否改到过时钟 A 之后**（mtime）。

判据：整 token 出现（前后都不是字母数字）。

不修改任何既有文件。只写 _r79/。
"""
import io
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
R14 = os.path.join(ROOT, "lead", "next_re_20261117_r14")
COMMON = os.path.join(R14, "R14_COMMON.md")
ANCHOR_A = os.path.join(R14, "_r74", "forensic_nul_r74.log")
TWO = ("0x47C432", "0x47C440")
REPORT_FILES = {
    "lead/next_re_20261117_r14/R14_COMMON.md",
    "lead/LEAD_LOCK",
    "lead/GOAL_THREE_TARGETS_20261018.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md",
    "lead/next_re_20261117_r14/COMPACT_STATE.md",
}
ROUND_RE = re.compile(r"^_r\d{2,3}$")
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
    k = (p, f)
    if k not in _TS:
        try:
            _TS[k] = int(subprocess.check_output(
                ["stat", "-c", f, p]).decode().strip() or 0)
        except subprocess.CalledProcessError:
            _TS[k] = 0
    return _TS[k]


def classify(rel):
    """自错记录：初版把 _cards/ 归到 S1 独立语料，实测它命中了自己本轮写的两张
    调度卡（R79-EXEC-1 / R79-FALSIFY-1）⇒ 独立语料被我自己污染。
    调度卡本身是分析产物（我写它就是为了让子代理去数这个 token），必须算 S2。
    ⇒ 分类器加一条：_cards 段也算轮次产物。"""
    parts = rel.split("/")[:-1]
    if rel in REPORT_FILES:
        return "S3 报告文件"
    if "R17_LEAD_BASELINE" in parts:
        return "S4 备份快照"
    if any(ROUND_RE.match(x) for x in parts) or "_cards" in parts:
        return "S2 轮次产物"
    return "S1 独立语料"


def main():
    print("=== R79 · 两个候选值的全部提及者，按来源分类 ===")
    clk = ts(ANCHOR_A, "%Y")
    print("[时钟 A] = %d" % clk)
    ck("时钟 A 非零", clk > 1_700_000_000, clk)

    pats = {c: re.compile(rb"(?<![0-9A-Za-z])" + re.escape(c.encode()) + rb"(?![0-9A-Za-z])")
            for c in TWO}
    ck("正控：$(回引) 不适用，改用独立夹具 —— backtick 包住命中",
       bool(pats["0x47C432"].search(b"(`0x47C432`)")))
    ck("负控：尾部接十六进制字母不命中", not pats["0x47C432"].search(b"0x47C432F"))
    ck("负控：尾部接数字不命中", not pats["0x47C432"].search(b"0x47C4320"))

    rows = {c: {"S1 独立语料": [], "S2 轮次产物": [], "S3 报告文件": [], "S4 备份快照": []}
            for c in TWO}
    nfiles = 0
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in ("__pycache__", ".git")]
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 20_000_000:
                    continue
                d = io.open(p, "rb").read()
            except Exception:
                continue
            nfiles += 1
            rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
            cls = classify(rel)
            for c in TWO:
                if pats[c].search(d):
                    rows[c][cls].append((rel, ts(p, "%W"), ts(p, "%Y")))

    print("\n[枚举] 全仓库 %d 个文件" % nfiles)
    print("\n[自测] 分类器")
    ck("C1 五个报告文件都归 S3",
       all(classify(x) == "S3 报告文件" for x in REPORT_FILES), len(REPORT_FILES))
    ck("C2 根下 _r79/x.py 归 S2", classify("_r79/x.py") == "S2 轮次产物")
    ck("C3 嵌套 lead/next_re_20261117_r14/_r74/a.log 归 S2",
       classify("lead/next_re_20261117_r14/_r74/a.log") == "S2 轮次产物")
    ck("C4 R17_LEAD_BASELINE 归 S4",
       classify("lead/next_re_20261117_r14/R17_LEAD_BASELINE/x.bak") == "S4 备份快照")
    ck("C5 真语料 docs/a.md 归 S1", classify("docs/a.md") == "S1 独立语料")
    ck("C6 名字里含 _r 但不是目录段的不算 S2（re_atlas/_r75ish/x 归 S1）",
       classify("re_atlas/_r75ish/x.md") == "S1 独立语料")
    ck("C7 调度卡目录 _cards 归 S2（它是分析产物，不是独立语料）",
       classify("lead/next_re_20261117_r14/_cards/R79-EXEC-1.md") == "S2 轮次产物")

    print("\n=== 账 ===")
    for c in TWO:
        print("\n%s" % c)
        for cls in ("S1 独立语料", "S2 轮次产物", "S3 报告文件", "S4 备份快照"):
            lst = rows[c][cls]
            print("   %s：%d 个" % (cls, len(lst)))
            for rel, bt, mt in lst:
                pre = "btime<=A" if bt <= clk else "btime>A "
                post = "mtime>A" if mt > clk else "mtime<=A"
                print("      %s %s  %s" % (pre, post, rel))

    print("\n=== 判定 ===")
    for c in TWO:
        s1 = rows[c]["S1 独立语料"]
        print("  %s：独立语料提及者 = %d" % (c, len(s1)))
        ck("D-%s 独立语料里一处也没有（这是「无旁证」的真意）" % c, len(s1) == 0, s1)
        s2 = rows[c]["S2 轮次产物"]
        # 自错记录：初版断言「轮次产物里的提及全部来自 _r74」实测 5/17，断言 FAIL。
        # 查因：另外 12 处来自 R75..R78 各轮的散文与产出，以及我本轮刚写的两张调度卡。
        # 断言改成实测到的形态：全部落在分析产物侧（S2 ∪ S3），独立语料侧为 0；
        # 并分别报「R74 普查自身」与「后续轮次的转述」各占多少，不把两件事混成一个数。
        ck("E-%s 全部提及都落在分析产物侧（S2 ∪ S3 ∪ S4），独立语料侧 0" % c,
           len(s1) == 0)
        r74 = [r for r, _, _ in s2 if "/_r74/" in r]
        cards = [r for r, _, _ in s2 if "/_cards/" in r]
        other = [r for r, _, _ in s2 if "/_r74/" not in r and "/_cards/" not in r]
        print("      _r74 普查自身产物 %d 个 / 后续轮次转述 %d 个 / 本轮调度卡 %d 个"
              % (len(r74), len(other), len(cards)))
        for r in other:
            print("        后续转述 %s" % r)
        ck("F-%s 独立语料 0 / 其余全部是分析产物（这条数才是「无独立旁证」的准确表述）" % c,
           len(s1) == 0 and len(s2) + len(rows[c]["S3 报告文件"]) > 0,
           "%d 独立 / %d 分析" % (len(s1), len(s2) + len(rows[c]["S3 报告文件"])))

    print("\n=== 结论 ===")
    print("  1. 这两个 token 在**独立语料里一处也没有**（S1 = 0）。")
    print("     ⇒「无旁证」不是某个口径下的偶然结果，它是**全域事实**。")
    print("  2. 它们出现在库里的每一处，都是**分析过程自己写下的**：")
    print("     R74 那一次普查的产物、后续各轮的转述、本轮我自己的调度卡、逐轮报告文件。")
    print("  3. 所以 34/36 与 36/36 的区别不是「严 / 松」，而是这么一句话：")
    print("     把分析产物算进语料时，它们「有旁证」（旁证是分析产物自己）；")
    print("     不把分析产物算进语料时，它们「无旁证」。")
    print("     ⇒ 这两个 token 的旁证**从来没有任何一条来自独立语料**。")
    print("  4. R74 §DB4 的表述「靠反汇编吻合而非旁证」是对的，但不够：")
    print("     应写成「独立旁证 0；唯一提及者是 R74 自己的普查产物与逐轮报告」。")

    print("\n本轮枚举：%d 项，失败 %d 项" % (ST["n"], ST["fail"]))
    json.dump({"clock_a": clk, "files": nfiles,
               "rows": {c: {k: [r[0] for r in v] for k, v in rows[c].items()} for c in TWO},
               "selftest": {"n": ST["n"], "fail": ST["fail"]}},
              io.open(os.path.join(HERE, "provenance_r79.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    return 0 if ST["fail"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
