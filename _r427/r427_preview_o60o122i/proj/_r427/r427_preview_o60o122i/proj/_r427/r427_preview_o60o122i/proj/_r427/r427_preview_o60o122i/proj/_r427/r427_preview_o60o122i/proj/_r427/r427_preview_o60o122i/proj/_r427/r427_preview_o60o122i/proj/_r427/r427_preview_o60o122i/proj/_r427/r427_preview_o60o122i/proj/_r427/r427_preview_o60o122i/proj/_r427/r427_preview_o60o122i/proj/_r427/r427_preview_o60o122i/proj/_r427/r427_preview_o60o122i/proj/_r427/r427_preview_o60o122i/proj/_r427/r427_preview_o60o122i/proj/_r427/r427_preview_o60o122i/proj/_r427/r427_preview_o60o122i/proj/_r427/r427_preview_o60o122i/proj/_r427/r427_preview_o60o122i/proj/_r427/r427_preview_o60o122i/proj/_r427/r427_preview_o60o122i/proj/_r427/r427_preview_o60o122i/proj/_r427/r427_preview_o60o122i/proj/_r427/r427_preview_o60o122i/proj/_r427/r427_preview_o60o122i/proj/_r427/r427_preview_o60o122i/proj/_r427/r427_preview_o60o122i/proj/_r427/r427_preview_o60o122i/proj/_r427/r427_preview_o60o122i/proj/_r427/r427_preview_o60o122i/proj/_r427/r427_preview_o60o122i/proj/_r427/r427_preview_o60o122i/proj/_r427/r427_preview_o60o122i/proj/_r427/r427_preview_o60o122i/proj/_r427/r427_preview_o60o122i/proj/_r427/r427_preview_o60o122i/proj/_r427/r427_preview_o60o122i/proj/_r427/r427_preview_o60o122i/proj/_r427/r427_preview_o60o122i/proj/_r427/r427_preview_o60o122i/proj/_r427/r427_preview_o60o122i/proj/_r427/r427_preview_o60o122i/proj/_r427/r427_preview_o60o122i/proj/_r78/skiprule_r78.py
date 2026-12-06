#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R78 · 排除规则的锚定位置：R77 的 SKIP_PREFIX 只锚在仓库根，漏掉 14 个嵌套轮次目录

为什么要有这一条：
  R77 §DD3 报「域 = 文本 4,679 文件」，其排除项写在 c0full_r77.py 里：
      SKIP_PREFIX = ("lead/next_re_20261117_r14/R17_LEAD_BASELINE/", "_r75/", "_r76/", "_r77/")
  匹配方式是 rel.startswith(s)。"_r75/" 这种写法**只对仓库根下的 _r75/ 生效**。
  但本库还有 lead/next_re_20261117_r14/_r62/ ... _r75/ 这 14 个**嵌套**轮次目录，
  它们全是历轮分析产物 —— 正是 R76 §DC9 ④ 那条「分析产物自指」要排除的东西。
  本算子只做一件事：把「按前缀排除」与「按路径段排除」两种写法逐项对账。

覆盖：
  · 全库文本文件按 R77 谓词枚举，报两种排除规则各排掉多少文件 / 多少字节 / 多少 C0 站点。
  · 断言：被前缀规则漏掉的嵌套产物里 C0 站点数为 0 ⇒ 61 这个数不受影响（但分母受影响）。
  · 正控：在临时目录造一个嵌套 _r78 样本，段规则必须排掉它、前缀规则必须漏掉它。
不覆盖：
  · 不改任何脚本、不改任何数据；不判断「该不该把嵌套轮次产物算进语料」（口径边界）。
  · 不覆盖 R17_LEAD_BASELINE/ 内部。

不修改任何既有文件。
"""

from __future__ import annotations

import json
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r78"

BIN_EXT = {
    ".exe", ".dll", ".png", ".shp", ".zip", ".mix", ".sav", ".tlb", ".map",
    ".obj", ".bin", ".pdb", ".ico", ".jpg", ".jpeg", ".gif", ".bmp", ".7z",
    ".tar", ".gz", ".pyc",
}
SKIP_PARTS = {"__pycache__", ".git"}

# R77 原文（逐字，不改一个字）
R77_SKIP_PREFIX = (
    "lead/next_re_20261117_r14/R17_LEAD_BASELINE/",
    "_r75/", "_r76/", "_r77/",
)
# R78 的对照写法：按**路径段**排除，且 _rNN 形态用正则段匹配（不锚定根）
SEG_BASELINE = "R17_LEAD_BASELINE"
SEG_ROUND = re.compile(r"^_r\d{2,3}$")

EXCLUDED_BYTES = {0x09, 0x0A, 0x0D}

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def c0_sites(data: bytes):
    return [i for i, b in enumerate(data) if b < 0x20 and b not in EXCLUDED_BYTES]


def is_text(path: Path, data: bytes):
    if path.suffix.lower() in BIN_EXT:
        return False
    for enc in ("utf-8", "gb18030"):
        try:
            data.decode(enc)
            return True
        except Exception:
            pass
    return False


def skip_prefix_r77(rel: str) -> bool:
    """R77 原文写法：整串 startswith。"""
    return any(rel.startswith(s) for s in R77_SKIP_PREFIX)


def skip_segment_r78(rel: str) -> bool:
    """R78 对照写法：任一**路径段**命中即排除，_rNN 段用正则。"""
    parts = rel.split("/")
    for seg in parts[:-1]:            # 只看目录段，文件名不参与
        if seg == SEG_BASELINE:
            return True
        if SEG_ROUND.match(seg):
            return True
    return False


def main():
    print("=== R78 · 排除规则的锚定位置 ===")

    # ---------------------------------------------------------------- 自测
    print("\n[自测] 两条排除谓词（正控 / 负控 / 差异断言）")
    cases = [
        # (路径, 前缀规则应排, 段规则应排, 说明)
        ("_r75/a.py", True, True, "根下 _r75"),
        ("lead/next_re_20261117_r14/_r75/a.py", False, True, "嵌套 _r75（本轮争点）"),
        ("lead/next_re_20261117_r14/R17_LEAD_BASELINE/x.bak", True, True, "基线目录"),
        ("lead/GOAL_THREE_TARGETS_20261018.md", False, False, "真语料"),
        ("_r78/foo.md", False, True, "本轮自己的目录"),
        ("lead/next_re_20261117_r14/_cards/R78-EXEC-1.md", False, False, "卡面不是 _rNN 段"),
        ("re_atlas/_r75ish/note.md", False, False, "段名不是 _rNN 形态，不得误排"),
    ]
    for rel, want_p, want_s, why in cases:
        got_p, got_s = skip_prefix_r77(rel), skip_segment_r78(rel)
        check("前缀规则 %s -> %s（%s）" % (rel, want_p, why), got_p == want_p, got_p)
        check("段规则   %s -> %s（%s）" % (rel, want_s, why), got_s == want_s, got_s)
    check("两条规则至少在 2 个样本上结论不同（否则本算子零信息格）",
          sum(1 for rel, wp, ws, _ in cases if wp != ws) >= 2,
          [(rel, wp, ws) for rel, wp, ws, _ in cases if wp != ws])

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        nested = t / "lead" / "next_re_20261117_r14" / "_r78"
        nested.mkdir(parents=True)
        f = nested / "note.md"
        f.write_bytes(b"nested artifact\n")
        rel = f.relative_to(t).as_posix()
        check("正控：临时目录里造的嵌套 _r78 样本，前缀规则漏掉它",
              skip_prefix_r77(rel) is False, rel)
        check("正控：同一样本，段规则排掉它", skip_segment_r78(rel) is True, rel)
        root_one = t / "_r78"
        root_one.mkdir()
        g = root_one / "note.md"
        g.write_bytes(b"root artifact\n")
        relg = g.relative_to(t).as_posix()
        # 第一版这里断言「两条规则都排掉」—— 实测 FAIL。原因不是判据坏，是**断言造错**：
        # R77 的 SKIP_PREFIX 里只有 _r75/_r76/_r77，没有 _r78（那时 _r78 还不存在）。
        # 所以对根下 _r78 前缀规则必然不排 —— 这条反控原本不可能成立（零信息格，
        # 与 R74 §DB9 ⑤ / R77 §DD12 ⑤ 同族，本轮第 2 次踩）。改成可满足且仍有鉴别力的形态：
        check("负控前置事实：R77 的排除清单里没有 _r78（那时它还不存在）",
              "_r78/" not in R77_SKIP_PREFIX, list(R77_SKIP_PREFIX))
        check("负控：根下 _r78 样本，段规则排掉它（前缀规则按构造不排）",
              skip_segment_r78(relg) and not skip_prefix_r77(relg), relg)

    # ---------------------------------------------------------------- 全库枚举
    print("\n[枚举] 全库文本文件（R77 谓词：非二进制后缀 + utf-8 或 gb18030 可解）")
    alltext = {}
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or (set(p.parts) & SKIP_PARTS):
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            data = p.read_bytes()
        except Exception:
            continue
        if is_text(p, data):
            alltext[rel] = data
    print("  文本文件总数（未排除任何目录）%d" % len(alltext))

    by_p, by_s = {}, {}
    for rel, data in alltext.items():
        if skip_prefix_r77(rel):
            by_p[rel] = data
        if skip_segment_r78(rel):
            by_s[rel] = data
    print("  前缀规则排除 %d 文件 / %d B / C0 %d"
          % (len(by_p), sum(map(len, by_p.values())),
             sum(len(c0_sites(d)) for d in by_p.values())))
    print("  段规则  排除 %d 文件 / %d B / C0 %d"
          % (len(by_s), sum(map(len, by_s.values())),
             sum(len(c0_sites(d)) for d in by_s.values())))

    domain_p = {r: d for r, d in alltext.items() if not skip_prefix_r77(r)}
    domain_s = {r: d for r, d in alltext.items() if not skip_segment_r78(r)}
    print("  ⇒ R77 口径域 %d 文件；段口径域 %d 文件；差 %d"
          % (len(domain_p), len(domain_s), len(domain_p) - len(domain_s)))

    # ---------------------------------------------------------------- 差集是什么
    print("\n[差集] 前缀规则漏掉、段规则排掉的，到底是些什么文件")
    leaked = sorted(set(domain_p) - set(domain_s))
    print("  泄漏文件 %d 个 / %d B / C0 站点 %d"
          % (len(leaked), sum(len(alltext[r]) for r in leaked),
             sum(len(c0_sites(alltext[r])) for r in leaked)))
    per_dir = Counter()
    for rel in leaked:
        parts = rel.split("/")
        seg = [s for s in parts[:-1] if SEG_ROUND.match(s)]
        per_dir[seg[-1] if seg else "(none)"] += 1
    print("  按所在嵌套轮次目录分布：%s" % dict(sorted(per_dir.items())))
    # 自指防护（R76 §DC9 ④ 同族）：_r78 是本轮产物目录，它会随我多写一个脚本而增长。
    # 若把「泄漏 222」当成固定事实，下轮就会因为这个数变了而误以为库变了。
    # 所以把差集拆成「历轮嵌套产物（固定）」与「本轮自己的产物（自指）」两段分别报。
    hist = [r for r in leaked if not r.startswith("_r78/")
            and "/_r78/" not in r]
    own_r78 = [r for r in leaked if r not in hist]
    print("  其中：历轮嵌套产物 %d 个 / %d B；本轮 _r78 自有产物 %d 个 / %d B"
          % (len(hist), sum(len(alltext[r]) for r in hist),
             len(own_r78), sum(len(alltext[r]) for r in own_r78)))
    check("泄漏文件数 >= 100（否则这条结论是零信息格）", len(leaked) >= 100, len(leaked))
    check("历轮嵌套产物（不含本轮 _r78）也是 >= 100 个 ⇒ 结论不靠自指撑起来",
          len(hist) >= 100, len(hist))
    check("历轮嵌套产物的 C0 站点数为 0 ⇒ R77 的 61 不受影响",
          sum(len(c0_sites(alltext[r])) for r in hist) == 0,
          sum(len(c0_sites(alltext[r])) for r in hist))
    check("泄漏文件全部落在 _rNN 形态的嵌套目录里（差集归因单一）",
          all(any(SEG_ROUND.match(s) for s in rel.split("/")[:-1]) for rel in leaked),
          [r for r in leaked if not any(SEG_ROUND.match(s) for s in r.split("/")[:-1])][:5])
    check("泄漏文件里 C0 站点数为 0 ⇒ R77 的 61 不受影响，受影响的是分母",
          sum(len(c0_sites(alltext[r])) for r in leaked) == 0,
          sum(len(c0_sites(alltext[r])) for r in leaked))

    # ---------------------------------------------------------------- 61 不受影响
    print("\n[对账] 两个口径下的 C0 站点数必须相同（= 61）")
    sites_p = sorted((f, i, d[i]) for f, d in domain_p.items() for i in c0_sites(d))
    sites_s = sorted((f, i, d[i]) for f, d in domain_s.items() for i in c0_sites(d))
    check("前缀口径 C0 站点 = 61（应等于 R77 §DD3 与 c0full_r77.json）", len(sites_p) == 61,
          len(sites_p))
    check("段口径 C0 站点也 = 61", len(sites_s) == 61, len(sites_s))
    check("两个口径的站点集合逐点相同（对称差 = 0）", sites_p == sites_s,
          len(set(sites_p) ^ set(sites_s)))
    pb = Counter(b for _f, _i, b in sites_p)
    expect = {0x00: 46, 0x01: 1, 0x06: 1, 0x07: 2, 0x08: 1, 0x0B: 2, 0x0C: 6, 0x1B: 2}
    check("逐字节 46-1-1-2-1-2-6-2 与 R77 相同", dict(pb) == expect, dict(sorted(pb.items())))

    # ---------------------------------------------------------------- 校正后的分母
    print("\n[校正分母] 「全库文本文件」这个数到底该报多少")
    r77_domain_n = len(domain_p)
    print("  R77 原文报：4,679（= 当时的 %d 减去 R77 之后新建的 2 张卡）" % r77_domain_n)
    print("  本轮实测：前缀口径 %d；段口径 %d；差 %d 全是嵌套轮次产物"
          % (len(domain_p), len(domain_s), len(leaked)))
    check("段口径比前缀口径小，差额恰为泄漏文件数",
          len(domain_s) == len(domain_p) - len(leaked), len(domain_s))
    check("⇒ 「4,679 个文本文件」的分母里含 %d 个历轮分析产物，须写明" % len(leaked),
          len(leaked) > 0)

    payload = {
        "prefix_rule": list(R77_SKIP_PREFIX),
        "prefix_excluded_files": len(by_p),
        "prefix_excluded_bytes": sum(map(len, by_p.values())),
        "segment_excluded_files": len(by_s),
        "segment_excluded_bytes": sum(map(len, by_s.values())),
        "text_files_total": len(alltext),
        "domain_prefix_files": len(domain_p),
        "domain_segment_files": len(domain_s),
        "leaked_files": len(leaked),
        "leaked_hist_files": len(hist),
        "leaked_own_r78_files": len(own_r78),
        "leaked_bytes": sum(len(alltext[r]) for r in leaked),
        "leaked_c0_sites": sum(len(c0_sites(alltext[r])) for r in leaked),
        "leaked_by_dir": dict(sorted(per_dir.items())),
        "sites_prefix": len(sites_p),
        "sites_segment": len(sites_s),
        "sites_per_byte": {hex(k): v for k, v in sorted(pb.items())},
        "selftest": ST,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "skiprule_r78.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                           encoding="utf-8")
    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
