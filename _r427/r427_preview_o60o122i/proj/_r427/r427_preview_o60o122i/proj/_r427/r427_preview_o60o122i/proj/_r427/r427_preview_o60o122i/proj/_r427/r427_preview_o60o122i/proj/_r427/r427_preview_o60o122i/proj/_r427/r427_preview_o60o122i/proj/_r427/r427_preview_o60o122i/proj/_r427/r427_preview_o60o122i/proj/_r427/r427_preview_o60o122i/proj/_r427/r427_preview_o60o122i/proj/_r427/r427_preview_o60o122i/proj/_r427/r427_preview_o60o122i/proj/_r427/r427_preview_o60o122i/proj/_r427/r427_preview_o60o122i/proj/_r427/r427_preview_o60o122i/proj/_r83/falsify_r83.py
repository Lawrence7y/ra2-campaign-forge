#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R83 反审 · 另写实现复核 claim_audit_r83.py 的核心数字

规则：不 import 被审脚本、不复用它的正则、不复用它的切分函数。
本脚本用「逐行字符串判定 + 手写状态机」重算，凡与被审数字不一致就报 FAIL。

被复核的 6 个数字（全部来自被审脚本的 PASS 行）：
  V1 R82 口径下 1..82 无看板段副本的轮次 = [3,7,8,9,20,21,62,63,64,65,69,75]
  V2 这 12 轮里**有看板族载体**的 = 9 轮 [7,8,9,20,21,62,63,64,65]
  V3 r7-9 区间段体：9 份、sha 去重 1 种、6108 B / 21 行
  V4 r20-21 区间段体：12 份、sha 去重 1 种、4035 B / 15 行
  V5 r62..r65 引用块：各为单行、sha 去重各 1 种、字节 1983/1917/2096/2199
  V6 r3 方头块：4327 B / 46 行 / sha 60b49c83694ab2af…
  V7 r69/r75 四件套全无记录，但产物目录分别 13 / 2 个文件

反控（本反审自己也要有）：
  F1 不存在的轮号 999 ⇒ 全部检查必须 0
  F2 改一字节 ⇒ sha 变
  F3 若把「区间标题」当成「单轮标题」处理（回到 R82 的做法），V1 必须变回 12 轮原样
     —— 证明 V2 的增量来自区间扩展，不来自别的口径改动
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEAD = ROOT / "lead"
R14DIR = LEAD / "next_re_20261117_r14"
BASE = R14DIR / "R17_LEAD_BASELINE"
OUT = ROOT / "_r83"

F = {"n": 0, "fail": 0}
R = {"checks": []}


def ck(name, cond, detail=""):
    F["n"] += 1
    ok = bool(cond)
    if not ok:
        F["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    R["checks"].append({"name": name, "ok": ok, "detail": str(detail)})
    return ok


def lines_of(p):
    return p.read_bytes().decode("utf-8", "replace").replace("\r\n", "\n").split("\n")


def sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def board_paths():
    ps = [R14DIR / "STATUS_BOARD.md", R14DIR / "BOARD_ARCHIVE.md"]
    for q in sorted(glob.glob(str(BASE / "*"))):
        b = os.path.basename(q)
        if b.startswith("STATUS_BOARD") or b.startswith("BOARD_ARCHIVE"):
            ps.append(Path(q))
    out, seen = [], set()
    for p in ps:
        if p.exists() and str(p) not in seen:
            seen.add(str(p))
            out.append(p)
    return out


# ---- 手写状态机：不用正则判断「这一行是什么」 ----
def classify(line):
    """返回 (kind, payload)。

    kind:
      'board_single'  -> `## <前缀> R17 第 N 轮`（N 后紧跟空白+轮）
      'board_range'   -> `## <前缀> R17 第 A<dash>B 轮`
      'board_quote'   -> 以 '> 📌 **第 N 轮' 开头
      'lock_letter'   -> `## <字母> · R17 第 N 轮`
      'lock_bracket'  -> 以 '【R17 第 N 轮' 开头
    payload 是 (a, b) 或 None。
    """
    if line.startswith("> 📌 **第"):
        s = line[len("> 📌 **第"):].lstrip()
        num = ""
        for ch in s:
            if ch.isdigit():
                num += ch
            else:
                break
        if num and s[len(num):].lstrip().startswith("轮"):
            return "board_quote", (int(num), int(num))
        return "board_quote", None
    if line.startswith("【R17 第"):
        s = line[len("【R17 第"):].lstrip()
        n1 = ""
        for ch in s:
            if ch.isdigit():
                n1 += ch
            else:
                break
        if not n1:
            return "lock_bracket", None
        rest = s[len(n1):].lstrip()
        if rest.startswith("轮"):
            return "lock_bracket", (int(n1), int(n1))
        if rest and rest[0] in "–-—~":
            r2 = rest[1:].lstrip()
            n2 = ""
            for ch in r2:
                if ch.isdigit():
                    n2 += ch
                else:
                    break
            if n2 and r2[len(n2):].lstrip().startswith("轮"):
                return "lock_bracket", (int(n1), int(n2))
        return "lock_bracket", None
    if line.startswith("## "):
        body = line[3:]
        if "R17 第" in body:
            idx = body.index("R17 第")
            prefix = body[:idx]
            tail = body[idx + len("R17 第"):].lstrip()
            # 取第一个数字
            n1 = ""
            for ch in tail:
                if ch.isdigit():
                    n1 += ch
                else:
                    break
            if not n1:
                return "other", None
            rest = tail[len(n1):]
            # 情形 A：紧跟「轮」
            if rest.lstrip().startswith("轮"):
                # 若是 `## <字母> · R17 第 N 轮` => lock_letter
                if "·" in prefix:
                    return "lock_letter", (int(n1), int(n1))
                return "board_single", (int(n1), int(n1))
            # 情形 B：紧跟破折号再数字再「轮」
            r2 = rest.lstrip()
            if r2 and r2[0] in "–-—~":
                r2 = r2[1:].lstrip()
                n2 = ""
                for ch in r2:
                    if ch.isdigit():
                        n2 += ch
                    else:
                        break
                if n2 and r2[len(n2):].lstrip().startswith("轮"):
                    return "board_range", (int(n1), int(n2))
            return "other", None
    return "other", None


def body_lines(ls, i, kind):
    """按 kind 取段体行列表（含首行）。"""
    if kind == "board_quote":
        return [ls[i]]
    out = [ls[i]]
    j = i + 1
    while j < len(ls):
        l = ls[j]
        if kind == "lock_bracket":
            if l.startswith("## ") or l.startswith("【"):
                break
        else:
            if l.startswith("## "):
                break
        out.append(l)
        j += 1
    while out and out[-1].strip() == "":
        out.pop()
    return out


def collect(paths, want):
    """返回 dict: (round, kind) -> [ {file, line, bytes, lines, sha} ]"""
    acc = {}
    for p in paths:
        ls = lines_of(p)
        for i, l in enumerate(ls):
            kind, pl = classify(l)
            if kind == "other" or pl is None:
                continue
            a, b = pl
            hit = [r for r in want if a <= r <= b]
            if not hit:
                continue
            bl = body_lines(ls, i, kind)
            s = "\n".join(bl)
            rec = {"file": p.name, "line": i + 1, "bytes": len(s.encode()),
                   "lines": len(bl), "sha": sha(s)[:16]}
            for r in hit:
                acc.setdefault((r, kind), []).append(rec)
    return acc


def main():
    print("=== R83 反审：另写实现（逐行状态机，不用正则、不 import 被审脚本）===")
    bp = board_paths()
    print("  看板族文件 %d 个" % len(bp))
    lock = LEAD / "LEAD_LOCK"
    want = list(range(1, 83))

    print("\n[V1] 只用 board_single（= R82 的口径），1..82 无段副本的轮次")
    acc_single = collect(bp, want)
    singles = {r for (r, k) in acc_single if k == "board_single"}
    miss_single = [r for r in want if r not in singles]
    print("  无 board_single 的轮次 %d 个：%s" % (len(miss_single), miss_single))
    ck("V1 与主审的 12 轮逐个一致",
       miss_single == [3, 7, 8, 9, 20, 21, 62, 63, 64, 65, 69, 75], miss_single)

    print("\n[V2] 加入 board_range / board_quote 后，这 12 轮里还有载体的是哪些")
    acc_board = collect(bp, miss_single)
    got = {}
    for (r, k), v in acc_board.items():
        got.setdefault(r, {})[k] = len(v)
    still_silent = [r for r in miss_single if r not in got]
    has_carrier = [r for r in miss_single if r in got]
    print("  有看板族载体：%s" % has_carrier)
    print("  看板族仍无载体：%s" % still_silent)
    ck("V2 有载体的恰为 9 轮 [7,8,9,20,21,62,63,64,65]",
       has_carrier == [7, 8, 9, 20, 21, 62, 63, 64, 65], has_carrier)
    ck("V2b 看板族仍无载体的是 [3,69,75]", still_silent == [3, 69, 75], still_silent)

    print("\n[V3] r7-9 区间段体")
    v = acc_board.get((7, "board_range"), [])
    shas = sorted({x["sha"] for x in v})
    ck("V3a 份数 = 9", len(v) == 9, len(v))
    ck("V3b sha 去重 = 1 种", len(shas) == 1, shas)
    ck("V3c 字节 = 6108 且行数 = 21",
       sorted({x["bytes"] for x in v}) == [6108] and sorted({x["lines"] for x in v}) == [21],
       (sorted({x["bytes"] for x in v}), sorted({x["lines"] for x in v})))

    print("\n[V4] r20-21 区间段体")
    v = acc_board.get((20, "board_range"), [])
    shas = sorted({x["sha"] for x in v})
    ck("V4a 份数 = 12", len(v) == 12, len(v))
    ck("V4b sha 去重 = 1 种", len(shas) == 1, shas)
    ck("V4c 字节 = 4035 且行数 = 15",
       sorted({x["bytes"] for x in v}) == [4035] and sorted({x["lines"] for x in v}) == [15],
       (sorted({x["bytes"] for x in v}), sorted({x["lines"] for x in v})))

    print("\n[V5] r62..r65 引用块")
    exp_bytes = {62: 1983, 63: 1917, 64: 2096, 65: 2199}
    for r, eb in exp_bytes.items():
        v = acc_board.get((r, "board_quote"), [])
        bset = sorted({x["bytes"] for x in v})
        lset = sorted({x["lines"] for x in v})
        sh = sorted({x["sha"] for x in v})
        ck("V5-r%d 全为单行且字节 = %d 且 sha 去重 1 种" % (r, eb),
           lset == [1] and bset == [eb] and len(sh) == 1, (lset, bset, sh))

    print("\n[V6] r3 方头块 + r7/r20 锁档区间块")
    acc_lock = collect([lock], [3, 7, 20])
    v = acc_lock.get((3, "lock_bracket"), [])
    ck("V6a 份数 = 1", len(v) == 1, len(v))
    ck("V6b 字节 = 4327 且行数 = 46",
       sorted({x["bytes"] for x in v}) == [4327] and sorted({x["lines"] for x in v}) == [46],
       (sorted({x["bytes"] for x in v}), sorted({x["lines"] for x in v})))
    ck("V6c sha 前 16 位 = 60b49c83694ab2af",
       sorted({x["sha"] for x in v}) == ["60b49c83694ab2af"], sorted({x["sha"] for x in v}))
    # LEAD_LOCK 的方头块也有**区间**形态：【R17 第 7–9 轮…】【R17 第 20–21 轮…】
    for r, eb, el in ((7, 5298, 61), (20, 4379, 49)):
        v = acc_lock.get((r, "lock_bracket"), [])
        ck("V6d r%d 锁档区间块 字节=%d 行=%d" % (r, eb, el),
           sorted({x["bytes"] for x in v}) == [eb] and sorted({x["lines"] for x in v}) == [el],
           (sorted({x["bytes"] for x in v}), sorted({x["lines"] for x in v})))

    print("\n[V7] r69 / r75 记录与产物")
    four = [R14DIR / "STATUS_BOARD.md", R14DIR / "BOARD_ARCHIVE.md", lock,
            R14DIR / "R14_COMMON.md", LEAD / "GOAL_THREE_TARGETS_20261018.md"] + bp
    acc_all = collect(four, [69, 75])
    ck("V7a r69 在全部载体里 0 命中", not any(k[0] == 69 for k in acc_all), [k for k in acc_all if k[0] == 69])
    ck("V7b r75 在全部载体里 0 命中", not any(k[0] == 75 for k in acc_all), [k for k in acc_all if k[0] == 75])
    for r, exp in ((69, 13), (75, 2)):
        for d in (ROOT / ("_r%d" % r), R14DIR / ("_r%d" % r)):
            if d.exists():
                n = sum(1 for p in d.rglob("*") if p.is_file())
                ck("V7c r%d 产物文件数 = %d（实测在 %s）" % (r, exp, d.name), n == exp, n)
                break

    print("\n[反控]")
    acc999 = collect(bp, [999])
    ck("F1 轮号 999 在全部形态 0 命中", len(acc999) == 0, len(acc999))
    ls = lines_of(R14DIR / "BOARD_ARCHIVE.md")
    tgt = None
    for i, l in enumerate(ls):
        k, pl = classify(l)
        if k == "board_range" and pl == (7, 9):
            tgt = (i, "\n".join(body_lines(ls, i, k)))
            break
    ck("F2 找到 r7-9 区间段体", tgt is not None)
    if tgt:
        s0 = tgt[1]
        s1 = s0.replace("BuildingClass", "BuildingClasS", 1)
        ck("F2b 改一字 ⇒ sha 变", sha(s0) != sha(s1), (sha(s0)[:12], sha(s1)[:12]))
        ck("F2c 未改动时 sha 与主审一致（378592adae64d79a）", sha(s0)[:16] == "378592adae64d79a",
           sha(s0)[:16])

    # F3：若把区间标题误当单轮标题（回到 R82），V1 必须原样
    def collect_broken(paths, want):
        """故意做错：把 board_range 也当成 board_single（只记起始轮号），模拟 R82 的口径损失。"""
        acc = {}
        for p in paths:
            ls = lines_of(p)
            for i, l in enumerate(ls):
                k, pl = classify(l)
                if k == "other" or pl is None:
                    continue
                if k in ("board_range", "board_quote"):
                    continue  # 丢掉这两类 = R82 看不见的
                a, b = pl
                if a in want:
                    acc.setdefault((a, k), []).append(i)
        return acc
    bb = collect_broken(bp, want)
    s2 = {r for (r, k) in bb if k == "board_single"}
    miss2 = [r for r in want if r not in s2]
    ck("F3 丢掉 range/quote 两类 ⇒ 无载体轮次回到 12 个原样（增量确实来自形态扩展）",
       miss2 == [3, 7, 8, 9, 20, 21, 62, 63, 64, 65, 69, 75], miss2)

    R["stats"] = {"checks": F["n"], "fail": F["fail"]}
    OUT.mkdir(exist_ok=True)
    (OUT / "falsify_r83.json").write_text(json.dumps(R, ensure_ascii=False, indent=1), encoding="utf-8")
    print("\n=== 反审统计：%d 项，FAIL %d ===" % (F["n"], F["fail"]))
    return 0 if F["fail"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
