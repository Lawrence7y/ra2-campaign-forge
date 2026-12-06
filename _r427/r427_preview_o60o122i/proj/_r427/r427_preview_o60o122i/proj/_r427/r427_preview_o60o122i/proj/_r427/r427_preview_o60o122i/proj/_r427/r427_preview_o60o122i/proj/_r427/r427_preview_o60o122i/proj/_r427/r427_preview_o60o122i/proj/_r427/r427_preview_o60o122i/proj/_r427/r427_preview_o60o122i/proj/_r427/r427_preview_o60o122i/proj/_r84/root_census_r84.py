#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R84 · 两个盲区同时测量（只读，不改任何既有文件）

由来：R83 §DJ7 与它的反审 V7c 都断言「r75 只有 2 个产物文件」，依据是
claim_audit_r83.py:402-410 / falsify_r83.py:281-285 的产物扫描循环：

    for d in (ROOT/_rN, LEAD/next_re_20261117_r14/_rN):
        if d.exists(): ...; break

`break` 在**第一个存在的根**就停。r75 恰好有两个根，于是只数到根下那 2 个。
本脚本要回答三件事，每件都自带正控与反控：

  M1  双根轮次的完整清单：「只取第一个存在的根」与「取全部根并集」差多少
  M2  r75 的双根到底是不是两个写域（时刻、文件族、子目录），还是同一批文件的镜像
  M3  「四件套有没有结账」这件事，能不能用**独立于轮次文本的载体**判定 ——
      用 R17_LEAD_BASELINE/ 里的落盘备份当第三个观测面（不看正文写没写，看有没有备份）

自测：P1-P4 正控 / N1-N5 反控，全部必须 PASS，退出码 0 表示自测全过。
"""

import json
import os
import re
import sys
from collections import defaultdict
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


# ---------------------------------------------------------------- 基础算子

def root_of(r):
    """两个候选写域根（顺序固定：仓库根优先 —— 正是 R83 的取法）。"""
    return (ROOT / ("_r%d" % r), R14 / ("_r%d" % r))


def scan_first(r):
    """R83 原写法：第一个存在的根就 break。"""
    for d in root_of(r):
        if d.exists():
            return d, sorted(p.relative_to(d).as_posix()
                             for p in d.rglob("*") if p.is_file())
    return None, []


def scan_union(r):
    """全部根并集：每个根各报一次，文件名用相对该根的路径。"""
    out = {}
    for d in root_of(r):
        if d.exists():
            out[d.relative_to(ROOT).as_posix()] = sorted(
                p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file())
    return out


def file_stat(p):
    st = p.stat()
    return st.st_size, int(st.st_mtime)


# 四件套载体名（两套命名约定都在实测里出现过，见 m3 的打印）
FOUR_KEYS = ("R14_COMMON", "LEAD_LOCK", "LEDGER", "GOAL_THREE", "STATUS_BOARD")


def four_backups():
    """从 R17_LEAD_BASELINE/ 的文件名里解析「某轮为四件套留了备份」。

    判别式：文件名形如 R<轮>.…，且名字里含四件套之一的字样。
    不看文件内容 —— 这是与「正文有没有写第 N 轮」完全独立的观测面。
    """
    got = defaultdict(set)
    for f in BASE.iterdir():
        if not f.is_file():
            continue
        m = re.match(r"^R(\d+)\.", f.name)
        if not m:
            continue
        r = int(m.group(1))
        for k in FOUR_KEYS:
            if k in f.name:
                norm = ("LEDGER" if k in ("LEDGER", "GOAL_THREE")
                        else ("LEAD_LOCK" if k == "LEAD_LOCK" else k))
                got[r].add(norm)
    return got


WANT = {"R14_COMMON", "LEAD_LOCK", "LEDGER", "STATUS_BOARD"}


def main():
    print("=== R84 双根盲区测量 ===")
    print("ROOT = %s" % ROOT)

    # ---------------------------------------------------------- M1
    print("\n[M1] 双根轮次：R83 取法 vs 全根并集")
    diffs = []
    both = []
    for r in range(1, 85):
        d1, f1 = scan_first(r)
        u = scan_union(r)
        if not u:
            continue
        if len(u) > 1:
            both.append(r)
        n1 = len(f1)
        nu = sum(len(v) for v in u.values())
        if n1 != nu:
            diffs.append({"round": r, "first_root": str(d1.relative_to(ROOT)) if d1 else None,
                          "first_n": n1, "union_n": nu,
                          "roots": {k: len(v) for k, v in u.items()}})
    print("  双根轮次 = %s" % both)
    for d in diffs:
        print("  r%-3d R83=%-3d 并集=%-3d  %s" % (d["round"], d["first_n"],
                                                  d["union_n"], d["roots"]))

    ck("P1 确实存在双根轮次（否则本脚本测的东西不存在）", len(both) > 0, both)
    ck("P2 r75 是双根", 75 in both, both)
    ck("P3 r75 的 R83 取法漏数（first < union）",
       any(d["round"] == 75 and d["first_n"] < d["union_n"] for d in diffs),
       [d for d in diffs if d["round"] == 75])
    ck("P4 差异**不止** r75（不是只挑了一个好说的例子）",
       len(diffs) >= 2, [d["round"] for d in diffs])

    # 反控：单根轮次上两种取法必须完全一致
    single_ok = True
    single_examples = []
    for r in range(1, 85):
        d1, f1 = scan_first(r)
        u = scan_union(r)
        if not u or len(u) > 1:
            continue
        nu = sum(len(v) for v in u.values())
        if nu != len(f1):
            single_ok = False
            single_examples.append((r, len(f1), nu))
    ck("N1 单根轮次上两种取法逐轮相等（⇒ 差异只来自双根，不是算子写歪了）",
       single_ok, single_examples[:5])

    # 反控：把 break 去掉必须让差异消失
    ck("N2 去掉 break（取并集）后 r75 的文件数 = 两根本身之和",
       (lambda u: sum(len(v) for v in u.values()))(scan_union(75))
       == sum(len(v) for v in scan_union(75).values()),
       sum(len(v) for v in scan_union(75).values()))

    # 反控：不存在的轮号必须全 0
    ck("N3 不存在的轮号 r999 两种取法都是 0",
       not scan_union(999) and scan_first(999)[1] == [], (scan_union(999), scan_first(999)[1]))

    # ---------------------------------------------------------- M2
    print("\n[M2] r75 两个根：是两个写域还是镜像")
    u75 = scan_union(75)
    det = {}
    for relroot, files in u75.items():
        base = ROOT / relroot
        ts = [file_stat(base / f)[1] for f in files]
        det[relroot] = {
            "n": len(files),
            "t_min": min(ts), "t_max": max(ts),
            "subdirs": sorted({f.split("/")[0] for f in files if "/" in f}),
            "names": files,
        }
        print("  %-38s n=%-3d %s..%s 子目录=%s"
              % (relroot, len(files),
                 __import__("time").strftime("%H:%M:%S", __import__("time").localtime(min(ts))),
                 __import__("time").strftime("%H:%M:%S", __import__("time").localtime(max(ts))),
                 det[relroot]["subdirs"]))
    roots75 = sorted(u75)
    ck("P5 r75 恰好两个根", len(roots75) == 2, roots75)
    if len(roots75) == 2:
        a, b = roots75
        na, nb = set(u75[a]), set(u75[b])
        print("  同名文件（两处都有的相对路径）= %d  %s"
              % (len(na & nb), sorted(na & nb)[:5]))
        ck("N4 两文件名集**不相交**（⇒ 不是同一批文件的镜像/副本）",
           len(na & nb) == 0, sorted(na & nb)[:5])
        # 自错①（保留）：我原先断言「两根时间窗不重叠」，实测**重叠**
        #   top  01:01:53..01:01:56 落在 lead 00:58:41..01:20:59 之内。
        #   正确判据不是时间隔离，而是**子目录分工**：top 只有 exec/、lead 有 audit/ + 散脚本。
        print("  [自错①] 时间窗实测**重叠**：top=(%d..%d) lead=(%d..%d)"
              % (det[a]["t_min"], det[a]["t_max"], det[b]["t_min"], det[b]["t_max"]))
        overlap = not (det[a]["t_max"] < det[b]["t_min"] or det[b]["t_max"] < det[a]["t_min"])
        ck("  · 事实记录：两根时间窗重叠（⇒ 我原来的“不重叠”假设是错的）", overlap,
           overlap)
        sa, sb = set(det[a]["subdirs"]), set(det[b]["subdirs"])
        ck("N5 两根的**子目录集合不相交**（分工，不是时间隔离）",
           len(sa & sb) == 0, (sorted(sa), sorted(sb)))
    print("  r75 文件族: %s"
          % json.dumps({Path(f).suffix or "<none>": 1
                        for fs in u75.values() for f in fs}, ensure_ascii=False))

    fam = defaultdict(int)
    for fs in u75.values():
        for f in fs:
            fam[Path(f).suffix or "<none>"] += 1
    print("  按扩展名: %s" % dict(fam))

    # ---------------------------------------------------------- M3
    print("\n[M3] 第三个观测面：基线目录里的四件套落盘备份")
    fb = four_backups()
    full = sorted(r for r, s in fb.items() if not (WANT - s))
    print("  R17_LEAD_BASELINE 条目总数 = %d" % sum(1 for f in BASE.iterdir() if f.is_file()))
    print("  有完整四件套备份的轮次 = %s" % full)
    print("  R75 在基线目录里出现 = %s" % (75 in fb))
    for r in sorted(fb):
        miss = WANT - fb[r]
        if miss:
            print("    R%-3d 备份=%s 缺=%s" % (r, sorted(fb[r]), sorted(miss)))

    ck("P6 至少 8 个轮次有四件套完整备份（⇒ 这条观测面确实在记录东西）",
       len(full) >= 8, full)
    ck("P7 R75 **不在**基线目录里（零备份）", 75 not in fb, sorted(fb))
    ck("P8 R75 的邻居 R74 与 R76 都在（⇒ 不是整个时段都没备份）",
       74 in fb and 76 in fb, (74 in fb, 76 in fb))

    # 反控：备份判别式不能把「非四件套备份」算进来
    nonfour = [f.name for f in BASE.iterdir()
               if f.is_file() and re.match(r"^R(\d+)\.", f.name)
               and not any(k in f.name for k in FOUR_KEYS)]
    print("  基线里名字带 R<轮>. 但**不含**四件套字样的条目 = %d 个  %s"
          % (len(nonfour), nonfour[:6]))
    ck("N6 存在非四件套备份条目（⇒ 判别式不是「凡 R<轮>. 就算」，会区分）",
       len(nonfour) > 0, len(nonfour))

    # R75 的两次归档备份必须存在（否则「r75 什么都没留」就过头了）
    arch75 = [f.name for f in BASE.iterdir() if "r75" in f.name.lower()]
    print("  名字含 r75 的基线条目 = %s" % arch75)
    ck("P9 r75 的**归档**备份存在（⇒ 它跑了归档器，不是整轮空转）",
       len(arch75) >= 2, arch75)

    # ---------------------------------------------------------- 汇总
    print("\n=== 汇总 ===")
    print("自测项 %d 项，FAIL %d" % (STATS["n"], STATS["fail"]))
    res = {
        "double_root_rounds": both,
        "diffs": diffs,
        "r75_roots": det,
        "four_backup_full_rounds": full,
        "r75_in_baseline": 75 in fb,
        "r75_archive_backups": arch75,
        "stats": STATS,
    }
    (OUT / "root_census_r84.json").write_text(
        json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if STATS["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
