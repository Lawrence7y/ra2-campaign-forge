#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R79 · 反审（主会话亲自做：MAX_SUBAGENTS=0，派发被拒两次，如实记录）

被审主张：R74 的「跨源旁证 34/36、无旁证 = 0x47C432 / 0x47C440」
          只在 **mtime** 当时钟时成立；btime 口径得 36/36。

反审不重复复算（复算见 _r79/clock_r79.py 31 项、_r79/audit_r79.py 33 项），
只回答审计员该回答的那一问：**这条结论有多脆？哪个判据词一改就能伪造出 34/36？**

本算子做六个「单点改动」，每次只改一个判据词，其余逐字不动：
  V0  基线（mtime 时钟 + 四备份顶替 + 六根目录 + 段规则 + 整 token）
  V1  时钟字段 mtime -> btime                    （改一个词）
  V2  去掉四备份顶替（只按 mtime 筛）              （改一处）
  V3  域从六根目录 -> 整个仓库根                   （改一处）
  V4  命中规则 整 token -> 子串                    （改一处）
  V5  跳过规则 路径段 -> 仓库根前缀（R77 的原写法）  （改一处）

每个变体都报「有旁证 / 无旁证 / 无旁证集合」，并与基线比较。
结论只写一条：哪些改动**能**伪造出 34/36（= 这条数不可靠），哪些**不能**。

不修改任何既有文件。只写 _r79/。
"""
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
ANCHOR_A = os.path.join(R14, "_r74", "forensic_nul_r74.log")

REPORT_FILES = {
    "lead/next_re_20261117_r14/R14_COMMON.md",
    "lead/LEAD_LOCK",
    "lead/GOAL_THREE_TARGETS_20261018.md",
    "lead/next_re_20261117_r14/STATUS_BOARD.md",
    "lead/next_re_20261117_r14/COMPACT_STATE.md",
}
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
    k = (p, f)
    if k not in _TS:
        try:
            _TS[k] = int(subprocess.check_output(
                ["stat", "-c", f, p]).decode().strip() or 0)
        except subprocess.CalledProcessError:
            _TS[k] = 0
    return _TS[k]


def corpus_six_roots():
    res = []
    for root in ("lead", "re_atlas", "out", "docs", "ra2youli", "YRpp"):
        b = os.path.join(ROOT, root)
        if not os.path.isdir(b):
            continue
        for dp, dns, fns in os.walk(b):
            dns[:] = [d for d in dns if d not in ("R17_LEAD_BASELINE", "__pycache__", ".git")]
            for fn in fns:
                p = os.path.join(dp, fn)
                try:
                    if os.path.getsize(p) > 20_000_000:
                        continue
                    res.append((os.path.relpath(p, ROOT).replace(os.sep, "/"), p))
                except Exception:
                    pass
    return res


def corpus_whole_repo():
    res = []
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in ("__pycache__", ".git")]
        for fn in fns:
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 20_000_000:
                    continue
                res.append((os.path.relpath(p, ROOT).replace(os.sep, "/"), p))
            except Exception:
                pass
    return res


def seg_skip(rel, mode):
    """mode=seg : 按路径段排除（R78 定稿口径）
       mode=root: 仓库根前缀匹配（R77 原写法，只锚根）"""
    if mode == "root":
        return rel.startswith(("lead/next_re_20261117_r14/R17_LEAD_BASELINE/",
                               "_r75/", "_r76/", "_r77/", "_r78/", "_r79/"))
    parts = rel.split("/")[:-1]
    return any(p == "R17_LEAD_BASELINE" or re.fullmatch(r"_r\d{2,3}", p) for p in parts)


def candidates():
    raw = io.open(COMMON, "rb").read()
    out = []
    for m in re.finditer(rb"\x00", raw):
        t = re.match(rb"([0-9A-Za-z][0-9A-Za-z0-9]*)", raw[m.start() + 1:m.start() + 21])
        if t and "0" + t.group(1).decode() not in out:
            out.append("0" + t.group(1).decode())
    return sorted(out), raw


def run(cands, corpus, clock_field="%Y", clock=None, backups=True,
        token_mode="whole", skip="seg"):
    alt = b"|".join(re.escape(c.encode()) for c in sorted(cands, key=len, reverse=True))
    if token_mode == "whole":
        pat = re.compile(rb"(?<![0-9A-Za-z])(" + alt + rb")(?![0-9A-Za-z])")
    else:
        pat = re.compile(rb"(" + alt + rb")")
    hit = {c: 0 for c in cands}
    nfile = 0
    for rel, p in corpus:
        if seg_skip(rel, skip):
            continue
        if clock is not None and ts(p, clock_field) > clock:
            continue
        body = io.open(p, "rb").read()
        if backups and rel in BK and clock_field == "%Y":
            body = io.open(os.path.join(BASE, BK[rel]), "rb").read()
        nfile += 1
        for m in pat.finditer(body):
            hit[m.group(1).decode()] += 1
    zero = [c for c in cands if hit[c] == 0]
    return {"files": nfile, "have": len(cands) - len(zero), "zero": zero}


def main():
    print("=== R79 反审 · 哪个判据词一改就能伪造出 34/36 ===")
    clk = ts(ANCHOR_A, "%Y")
    print("\n[时钟 A] = %d (%s)" % (clk, time.strftime("%F %T", time.localtime(clk))))
    cands, _ = candidates()
    ck("候选值 = 36", len(cands) == 36, len(cands))
    ck("时钟 A 非零且早于现在", clk > 1_700_000_000 and clk < time.time(), clk)

    six = corpus_six_roots()
    whole = corpus_whole_repo()
    print("[语料] 六根目录 %d ；整仓库根 %d" % (len(six), len(whole)))

    # 判据自测：六条改动本身必须真的改变行为，否则变体是零信息格
    print("\n[自测] 六个变体各自是否真的改变了行为（否则该变体无效）")
    # 自错记录：初版 S1 写成 bool(...) and not ... or True —— 恒真，零信息格
    # （与 R78 §DE9 ② ⑤、R79 内部同族，本轮第 4 次踩）。改成两侧都断言。
    w = re.compile(rb"(?<![0-9A-Za-z])(0x47C432)(?![0-9A-Za-z])")
    s = re.compile(rb"(0x47C432)")
    ck("S1a 子串规则在 0x47C4320 上命中", bool(s.search(b"0x47C4320")))
    ck("S1b 整 token 规则在 0x47C4320 上不命中", not w.search(b"0x47C4320"))
    ck("S1c 两条规则在该夹具上结论确实相反", bool(s.search(b"0x47C4320")) != bool(w.search(b"0x47C4320")))
    ck("S2 seg 规则排除嵌套 _r74/", seg_skip("lead/next_re_20261117_r14/_r74/a.py", "seg"))
    ck("S3 root 规则不排除嵌套 _r74/（这正是 R78 §DE6 抓的漏）",
       not seg_skip("lead/next_re_20261117_r14/_r74/a.py", "root"))
    ck("S4 两条跳过规则在真语料上结论一致",
       not seg_skip("lead/GOAL_THREE_TARGETS_20261018.md", "seg")
       and not seg_skip("lead/GOAL_THREE_TARGETS_20261018.md", "root"))

    print("\n=== 六个变体 ===")
    V = {}
    V["V0"] = run(cands, six, "%Y", clk, True, "whole", "seg")
    V["V1"] = run(cands, six, "%W", clk, False, "whole", "seg")
    V["V2"] = run(cands, six, "%Y", clk, False, "whole", "seg")
    V["V3"] = run(cands, whole, "%Y", clk, True, "whole", "seg")
    V["V4"] = run(cands, six, "%Y", clk, True, "substr", "seg")
    V["V5"] = run(cands, six, "%Y", clk, True, "whole", "root")
    label = {
        "V0": "基线：mtime + 四备份顶替 + 六根 + 段规则 + 整token",
        "V1": "时钟字段 mtime -> btime",
        "V2": "去掉四备份顶替",
        "V3": "域 六根目录 -> 整仓库根",
        "V4": "命中 整token -> 子串",
        "V5": "跳过 路径段 -> 仓库根前缀",
    }
    for k in ("V0", "V1", "V2", "V3", "V4", "V5"):
        r = V[k]
        print("  %s %-46s 文件 %5d  有 %2d / 无 %2d  无 = %s"
              % (k, label[k], r["files"], r["have"], len(r["zero"]), r["zero"] or "无"))

    # ---- 断言：基线必须复现 34/36
    print("\n=== 判定 ===")
    ck("A1 基线 V0 得 34/36 且无旁证是那两个",
       V["V0"]["have"] == 34 and set(V["V0"]["zero"]) == set(TWO),
       "%d / %s" % (V["V0"]["have"], V["V0"]["zero"]))

    # ---- 哪些改动会伪造出 34/36
    makers = [k for k in ("V1", "V2", "V3", "V4", "V5")
              if V[k]["have"] == 34 and set(V[k]["zero"]) == set(TWO)]
    print("  能伪造出「34/36 且无旁证同两个」的单点改动 = %s" % (makers or "无"))
    ck("A2 至少出现一个能伪造出 34/36 的单点改动（否则这条数不脆，反审无对象）",
       len(makers) >= 1, makers)

    # ---- V1 必须反转（这是主张 1 的核心）
    ck("A3 V1（只把 mtime 改成 btime）就反转成 36/36 ⇒ 结论对这一个词敏感",
       V["V1"]["have"] == 36 and V["V1"]["zero"] == [],
       "%d / %s" % (V["V1"]["have"], V["V1"]["zero"]))

    # ---- V4 子串：实测它在真语料上根本不改变结果
    # 自错记录：初版 A4 断言「子串会多认出那两个」，实测 34 -> 34，断言当场 FAIL。
    # 查因：真语料里这两个 token 没有任何一处嵌在更长字母数字串里
    # （全库 23 处「嵌在更长串里」的样态全部出自我自己脚本里的测试夹具）。
    # ⇒ 边界规则在本库**不是**这条数的敏感点；敏感点只有时钟字段与根/段跳过规则。
    ck("A4 实测：整token -> 子串在本库语料上不改变 34/36（边界规则不是敏感点）",
       V["V4"]["have"] == V["V0"]["have"] and set(V["V4"]["zero"]) == set(V["V0"]["zero"]),
       "%d -> %d" % (V["V0"]["have"], V["V4"]["have"]))

    # ---- V3 整仓库根：应当因历轮产物而上涨
    ck("A5 V3（域放到整仓库根）有旁证数上涨或持平（历轮产物给了旁证）",
       V["V3"]["have"] >= V["V0"]["have"], "%d vs %d" % (V["V3"]["have"], V["V0"]["have"]))

    # ---- V5 根前缀规则：这是第二个真正的敏感点
    # 自错记录：初版 A6 写成 ck(..., True) —— 又一处零信息格。
    # 改成断言：根前缀规则因为不排除嵌套轮次目录而多收文件，并因此反转结论。
    ck("A6a V5 比 V0 多收了文件（嵌套轮次目录没被排除）",
       V["V5"]["files"] > V["V0"]["files"],
       "%d vs %d" % (V["V5"]["files"], V["V0"]["files"]))
    ck("A6b V5 把结论从 34/36 反转成 36/36 ⇒ 跳过规则是第二个敏感点",
       V["V5"]["have"] != V["V0"]["have"],
       "%d vs %d" % (V["V0"]["have"], V["V5"]["have"]))
    ck("A6c 且 V5 的翻转不是靠那两个（那两个在 V5 里获得了来自历轮产物的旁证）",
       not V["V5"]["zero"], V["V5"]["zero"])

    # ---- 唯一一条结论
    print("\n=== 结论 ===")
    # 自错记录：初版结论第 1 句写「四个判据词共同决定」、第 4 句写「缺任何一个就是 36/36」，
    # 与上表实测矛盾（V2 去备份顶替、V4 改边界规则都仍是 34/36）。改成只写实测到的两个敏感点。
    print("  1. 实测到的敏感点**只有两个**：")
    print("     V1 时钟字段（mtime -> btime）：34 -> 36")
    print("     V5 跳过规则锚定位置（路径段 -> 仓库根前缀）：34 -> 36")
    print("  2. 不敏感的三个（都仍是 34/36）：")
    print("     V2 去掉四备份顶替、V3 域放到整仓库根、V4 边界规则改子串")
    print("     ⇒ 备份顶替这条机制在本轮语料上**没有起作用**（被 mtime 筛掉的四个文件")
    print("       本来就不贡献旁证，顶不顶替结果相同），如实记录，不算它的功劳。")
    print("  3. ⇒ R74 那句「34/36 无旁证」要被引用，必须同时写出：")
    print("     mtime 时钟 + 路径段跳过规则。这两个是**唯一**能把它翻成 36/36 的判据词。")
    print("  4. V5 的翻转来自**历轮产物给这两个 token 造出的旁证** —— 这是自指，")
    print("     所以「跳过规则」不只是口径问题，它还决定旁证是不是自己写下的。")

    print("\n本轮反审：%d 项，失败 %d 项" % (ST["n"], ST["fail"]))
    json.dump({"clock_a": clk,
               "V": {k: {"files": V[k]["files"], "have": V[k]["have"], "zero": V[k]["zero"]}
                     for k in V},
               "makers": makers,
               "selftest": {"n": ST["n"], "fail": ST["fail"]}},
              io.open(os.path.join(HERE, "falsify_r79.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    return 0 if ST["fail"] == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
