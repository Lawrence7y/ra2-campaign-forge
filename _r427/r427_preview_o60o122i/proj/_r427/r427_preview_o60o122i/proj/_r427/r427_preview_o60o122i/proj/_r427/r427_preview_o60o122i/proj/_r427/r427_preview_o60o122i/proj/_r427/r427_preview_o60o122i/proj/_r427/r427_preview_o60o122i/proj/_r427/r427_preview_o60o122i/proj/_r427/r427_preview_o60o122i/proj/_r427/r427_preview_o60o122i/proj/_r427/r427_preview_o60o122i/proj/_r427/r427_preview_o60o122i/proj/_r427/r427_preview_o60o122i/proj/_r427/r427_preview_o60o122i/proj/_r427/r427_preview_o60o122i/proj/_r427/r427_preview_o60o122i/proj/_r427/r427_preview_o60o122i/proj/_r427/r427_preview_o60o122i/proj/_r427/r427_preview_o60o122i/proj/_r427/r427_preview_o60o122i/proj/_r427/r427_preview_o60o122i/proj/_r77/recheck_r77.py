#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77 · 主会话复算：审计员（hy4, task 55）结论 + 执行员（deepseek, task 54）数字

按 §2.12 规则 D：子代理结论一律由主会话亲自复算，不复述。

复算三件事：
  A 审计员断言「全库 .py 964 个、失败恰好 1 个」—— 我方独立算子复算，并逐项对账枚举口径差异。
  B 执行员「.tsv 39 文件 / 4 断裂文件 / 614 断裂行 / STEP3 611 yes 3 no」。
  C 本轮新算子 c0full_r77.py 与 R74 crossfile_r74.py 的口径差（受约束 10 文件 vs 全库）。

不修改任何既有文件。
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import warnings
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r77"

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


# ---------------------------------------------------------------- A 审计员复算
def py_scan(exclude_prefixes):
    sel = []
    for p in sorted(ROOT.rglob("*.py")):
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        if any(rel.startswith(s) for s in exclude_prefixes):
            continue
        sel.append((rel, p))
    fails = []
    for rel, p in sel:
        data = p.read_bytes()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                compile(data, rel, "exec")
        except SyntaxError as e:
            fails.append({"file": rel, "kind": "SyntaxError", "line": e.lineno, "msg": str(e.msg)})
        except BaseException as e:  # noqa: BLE001 —— 故意宽，与审计员口径对齐
            fails.append({"file": rel, "kind": type(e).__name__, "line": 0, "msg": str(e)[:80]})
    return sel, fails


def main():
    print("=== A · 复算审计员（hy4 task 55）：「全库 .py 964、失败恰好 1」 ===")
    aud_scope = ("_r77/",)
    sel_a, fails_a = py_scan(aud_scope)
    print("  审计员口径（只排除 _r77/，不排除 R17_LEAD_BASELINE/ 与非 py 扩展）：%d 个 .py，失败 %d"
          % (len(sel_a), len(fails_a)))
    check("A1 审计员的文件总数 964 可复现", len(sel_a) == 964, len(sel_a))
    check("A2 审计员的失败数 1 可复现", len(fails_a) == 1, len(fails_a))
    check("A3 唯一失败文件是 _boot_b04_master.py",
          len(fails_a) == 1 and fails_a[0]["file"].endswith("_boot_b04_master.py"),
          fails_a[:1])
    check("A4 唯一失败文件的首个报错行号是 230",
          len(fails_a) == 1 and fails_a[0]["line"] == 230, fails_a[:1])
    check("A5 异常类型分布只有 SyntaxError（其它类型 0）",
          len(fails_a) == 1 and fails_a[0]["kind"] == "SyntaxError",
          Counter(f["kind"] for f in fails_a))

    # 我的卡的断言口径：排除全部 _r7x/
    my_scope = ("_r75/", "_r76/", "_r77/")
    sel_b, fails_b = py_scan(my_scope)
    print("  我的卡口径（排除 _r75/_r76/_r77）：%d 个 .py，失败 %d" % (len(sel_b), len(fails_b)))
    check("A6 我的卡里的 952 是这一个口径下的数", len(sel_b) == 952, len(sel_b))
    check("A7 两个口径的失败集合逐字相同（差异只在分母，不在分子）",
          {f["file"] for f in fails_a} == {f["file"] for f in fails_b},
          ({f["file"] for f in fails_a} ^ {f["file"] for f in fails_b}))
    # 差额枚举
    a_set = {r for r, _p in sel_a}
    b_set = {r for r, _p in sel_b}
    only_a = sorted(a_set - b_set)
    print("  口径差（审计员有、我没有）%d 个：" % len(only_a))
    for r in only_a:
        print("     ", r)

    # 正控/负控：合成样本
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "must_fail.py"
        bad.write_bytes(b"def broken(:\n    pass\n")
        good = Path(td) / "must_pass.py"
        good.write_bytes(b"def okay():\n    return 42\n")
        r1 = subprocess.run([sys.executable, "-c",
                             "import sys;compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec')",
                             str(bad)], capture_output=True)
        r2 = subprocess.run([sys.executable, "-c",
                             "import sys;compile(open(sys.argv[1],'rb').read(),sys.argv[1],'exec')",
                             str(good)], capture_output=True)
        check("A8 正控：合成必失败文件被 compile 拒", r1.returncode != 0)
        check("A9 负控：合成合法文件被 compile 接受", r2.returncode == 0)

    print("\n=== B · 复算执行员（deepseek task 54）：「.tsv 39 / 断裂 4 文件 614 行 / STEP3 611 yes 3 no」 ===")
    tsv = tsv_scan()
    for k, v in tsv.items():
        if k.startswith("_"):
            continue
        print("  %-22s %s" % (k, v))
    check("B1 .tsv 文件数 39 可复现", tsv["_files"] == 39, tsv["_files"])
    check("B2 含断裂的文件数 4 可复现", tsv["_files_with_break"] == 4, tsv["_files_with_break"])
    check("B3 断裂行总数 614 可复现", tsv["_breaks"] == 614, tsv["_breaks"])
    check("B4 三处 161 字节无 tab 行逐行命中",
          tsv["_rows161"] == 3, tsv["_rows161"])

    print("\n=== C · 我的 c0full 与 R74 crossfile 的口径差 ===")
    p = OUT / "c0full_r77.json"
    check("C1 c0full_r77.json 存在（算子先跑过）", p.is_file())
    if p.is_file():
        d = json.loads(p.read_text(encoding="utf-8"))
        check("C2 站点总数 61", d["total_sites"] == 61, d["total_sites"])
        check("C3 涉及文件 9", d["files"] == 9, d["files"])
        check("C4 R74 十文件内 49", d["in_r74_scope"] == 49, d["in_r74_scope"])
        check("C5 其外 12", d["out_of_r74_scope"] == 12, d["out_of_r74_scope"])
        check("C6 49 + 12 == 61（口径互补，无遗漏）",
              d["in_r74_scope"] + d["out_of_r74_scope"] == d["total_sites"])
        check("C7 算子自测 FAIL 0", d["selftest"]["fail"] == 0, d["selftest"])
        print("  逐字节：", d["per_byte"])

    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    (OUT / "recheck_r77.json").write_text(
        json.dumps({"selftest": ST, "auditor_scope_files": len(sel_a),
                    "my_scope_files": len(sel_b),
                    "auditor_fails": fails_a,
                    "scope_delta": only_a,
                    "tsv": {k: v for k, v in tsv.items() if not k.startswith('_files_dump')}},
                   ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if ST["fail"] == 0 else 1


def tsv_scan():
    res = {"_files": 0, "_files_with_break": 0, "_breaks": 0, "_rows161": 0}
    skip = ("lead/next_re_20261117_r14/R17_LEAD_BASELINE/", "_r77/")
    for p in sorted(ROOT.rglob("*.tsv")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(ROOT).as_posix()
        if any(rel.startswith(s) for s in skip):
            continue
        res["_files"] += 1
        data = p.read_bytes()
        lines = [l[:-1] if l.endswith(b"\r") else l for l in data.split(b"\n")]
        if lines and lines[-1] == b"":
            lines.pop()
        if not lines:
            continue
        hdr = lines[0].count(b"\t")
        bad = 0
        for l in lines[1:]:
            if not l.strip():
                continue
            if l.count(b"\t") != hdr:
                bad += 1
                if len(l) == 161 and b"\t" not in l:
                    res["_rows161"] += 1
        if bad:
            res["_files_with_break"] += 1
            res["_breaks"] += bad
    return res


if __name__ == "__main__":
    sys.exit(main())
