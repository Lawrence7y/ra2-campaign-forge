#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77 · 两件落盘的机械核验

一 · sets_611.tsv 的**逐字节还原**：把「字符级拆分」这一族的输入反推回原始值，
     并用兄弟文件做唯一性检验（含反控：换排序键后必须不再逐字节相同）。
二 · 门禁 5 个 FAIL 的产物 与 .tsv 列宽断裂 的**集合对应关系**（两条独立算子是否指向同一批文件）。

不修改任何既有文件。
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r77"
R14 = ROOT / "lead" / "next_re_20261117_r14"

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


# ------------------------------------------------------------------ 一 · 逐字节还原
def load_rows(p: Path):
    return [l for l in p.read_bytes().split(b"\n") if l]


def recover():
    base = ROOT / "lead" / "dropped611" / "raw"
    p611 = base / "sets_611.tsv"
    p681 = base / "sets_681.tsv"
    pmin = base / "sets_681_minus_611.tsv"
    orig = p611.read_bytes()
    r611 = load_rows(p611)
    r681 = [tuple(l.split(b"\t")) for l in load_rows(p681)[1:]]
    rmin = set(tuple(l.split(b"\t")) for l in load_rows(pmin)[1:])
    hdr = r611[0]

    # 拆分机制：每行每个 1 字节字段被 tab 隔开
    body = r611[1:]
    def _is_charsplit(line: bytes) -> bool:
        fields = line.split(b"\t")
        joined = b"".join(fields)
        return line == b"\t".join(bytes([c]) for c in joined)

    bad_rows = [i + 2 for i, l in enumerate(body) if not _is_charsplit(l)]
    check("R1 全 611 行都是「每个字符一个字段」的 tab 连接形态",
          bad_rows == [], bad_rows[:5])
    check("R2 字段数恒为 10（= 0X + 8 位十六进制）",
          {len(l.split(b"\t")) for l in body} == {10})
    check("R3 每个字段恒为 1 字节", {len(f) for l in body for f in l.split(b"\t")} == {1})

    # 还原：681 减去 681_minus_611，按 (callee, family, site) 排序，再按同样形态重写
    sub = [x for x in r681 if x not in rmin]
    check("R4 差集恰 611 行（= 611 的行数）", len(sub) == 611, len(sub))
    check("R5 差集的三元组互不相同（排序键唯一 ⇒ 还原唯一）",
          len(set(sub)) == 611, len(set(sub)))
    check("R6 差集第 3 列的多重集 == 611 行的还原值多重集",
          sorted(x[2] for x in sub) == sorted(b"".join(f) for l in body for f in [l.split(b"\t")]))

    rec = hdr + b"\n" + b"".join(
        b"\t".join(bytes([c]) for c in x[2]) + b"\n"
        for x in sorted(sub, key=lambda x: (x[2], x[0], x[1]))
    )
    check("R7 还原结果字节数相同", len(rec) == len(orig), (len(rec), len(orig)))
    check("R8 还原结果**逐字节相同**（sha256 相同）",
          hashlib.sha256(rec).hexdigest() == hashlib.sha256(orig).hexdigest(),
          hashlib.sha256(orig).hexdigest()[:16])

    # 反控 1：换排序键 ⇒ 必须不再逐字节相同
    rec_bad = hdr + b"\n" + b"".join(
        b"\t".join(bytes([c]) for c in x[2]) + b"\n"
        for x in sorted(sub, key=lambda x: (x[0], x[1]))
    )
    check("R9 反控 · 换成按 (family, site) 排序 ⇒ 不再逐字节相同（还原不是恒等式）",
          rec_bad != orig)
    # 反控 2：漏一行 ⇒ 必须不再相同
    rec_short = hdr + b"\n" + b"".join(
        b"\t".join(bytes([c]) for c in x[2]) + b"\n"
        for x in sorted(sub, key=lambda x: (x[2], x[0], x[1]))[:-1]
    )
    check("R10 反控 · 少写最后一行 ⇒ 不再相同", rec_short != orig)
    # 反控 3：兄弟文件自身合法的形态（3 列）不得被误认为同族
    check("R11 反控 · sets_681.tsv 每行恰 3 列（不是拆分形态）",
          {len(x) for x in r681} == {3})

    return {
        "orig_size": len(orig),
        "orig_sha256": hashlib.sha256(orig).hexdigest(),
        "recovered_sha256": hashlib.sha256(rec).hexdigest(),
        "rows": 611,
        "distinct_values": len({x[2] for x in sub}),
        "order_key": "(callee, family, site)",
        "source_files": [p681.relative_to(ROOT).as_posix(), pmin.relative_to(ROOT).as_posix()],
    }


# ------------------------------------------------------------------ 二 · 门禁 FAIL 与 tsv 断裂
def gate_fail_products():
    """跑 live 门禁，收集 FAIL 行的纪律号，再从 DISC_RECHECK.tsv 取产物路径。"""
    import subprocess
    r = subprocess.run([sys.executable, "check_disc.py"], cwd=str(R14),
                       capture_output=True, text=True)
    ids = []
    for line in (r.stdout + r.stderr).splitlines():
        if line.strip().startswith("FAIL") and "C11 id" in line:
            try:
                ids.append(line.split("C11 id")[1].split()[0].strip())
            except Exception:
                pass
    rows = [l.rstrip("\n").split("\t") for l in io.open(R14 / "DISC_RECHECK.tsv", encoding="utf-8")]
    prod = {}
    for rr in rows[1:]:
        if len(rr) == 7:
            prod[rr[0].strip()] = rr[4].strip().replace("\\", os.sep)
    return ids, prod, r.returncode


def tsv_width_breaks():
    out = {}
    skip = ("lead/next_re_20261117_r14/R17_LEAD_BASELINE/", "_r77/")
    for p in sorted(ROOT.rglob("*.tsv")):
        if not p.is_file() or "__pycache__" in p.parts:
            continue
        rel = p.relative_to(ROOT).as_posix()
        if any(rel.startswith(s) for s in skip):
            continue
        lines = [l[:-1] if l.endswith(b"\r") else l for l in p.read_bytes().split(b"\n")]
        if lines and lines[-1] == b"":
            lines.pop()
        if not lines:
            continue
        hdr = lines[0].count(b"\t")
        bad = [i for i, l in enumerate(lines) if i > 0 and l.strip() and l.count(b"\t") != hdr]
        if bad:
            out[rel] = bad
    return out


def main():
    print("=== 一 · sets_611.tsv 逐字节还原 ===")
    rec = recover()
    for k, v in rec.items():
        print("  %-18s %s" % (k, v))

    print("\n=== 二 · 门禁 FAIL 与 .tsv 列宽断裂 的集合对应 ===")
    ids, prod, rc = gate_fail_products()
    print("  live 门禁 exit=%d ；C11 FAIL 的纪律号 = %s" % (rc, ids))
    fails_files = {os.path.basename(p.replace(os.sep, "/")): n for n, p in prod.items() if n in ids}
    brk = tsv_width_breaks()
    brk_files = set(Path(f).name for f in brk)
    fail_tsv = {f for f in fails_files if f.endswith(".tsv")}
    print("  门禁 FAIL 的产物文件：%s" % sorted(fails_files))
    print("  .tsv 断裂的文件     ：%s" % sorted(brk_files))
    print("  两者交集            ：%s" % sorted(fail_tsv & brk_files))
    check("R12 门禁 5 个 FAIL 可复现", len(ids) == 5, ids)
    check("R13 其中 3 个产物是 .tsv", len(fail_tsv) == 3, sorted(fail_tsv))
    check("R14 这 3 个 .tsv 全部被列宽算子独立报为断裂（两条算子同向）",
          fail_tsv <= brk_files, (fail_tsv, brk_files))
    check("R15 列宽算子报断裂的非门禁文件恰 1 个（sets_611.tsv）",
          brk_files - fail_tsv == {"sets_611.tsv"}, brk_files - fail_tsv)
    check("R16 门禁 FAIL 里的另外 2 个产物是 anchor_check.txt（不是 .tsv，故列宽算子不适用）",
          sorted(set(fails_files) - fail_tsv) == ["anchor_check.txt"],
          sorted(set(fails_files) - fail_tsv))
    # 断裂行位置：必须都是最后一行
    pos_ok = {}
    for f, bad in brk.items():
        if Path(f).name not in fail_tsv:
            continue
        raw = (ROOT / f).read_bytes()
        lines = [l[:-1] if l.endswith(b"\r") else l for l in raw.split(b"\n")]
        if lines and lines[-1] == b"":
            lines.pop()
        # bad 是 0-based 行索引；最后一个非空行索引
        nz = [i for i, l in enumerate(lines) if l.strip()]
        pos_ok[f] = (bad == [nz[-1]]) if nz else False
    check("R17 门禁相关 3 个断裂行的位置都在文件末尾（追加行形态）",
          all(pos_ok.values()), pos_ok)

    payload = {"recovery": rec, "gate_fail_ids": ids,
               "gate_fail_products": fails_files,
               "tsv_break_files": sorted(brk_files),
               "selftest": ST}
    (OUT / "recover_r77.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                          encoding="utf-8")
    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
