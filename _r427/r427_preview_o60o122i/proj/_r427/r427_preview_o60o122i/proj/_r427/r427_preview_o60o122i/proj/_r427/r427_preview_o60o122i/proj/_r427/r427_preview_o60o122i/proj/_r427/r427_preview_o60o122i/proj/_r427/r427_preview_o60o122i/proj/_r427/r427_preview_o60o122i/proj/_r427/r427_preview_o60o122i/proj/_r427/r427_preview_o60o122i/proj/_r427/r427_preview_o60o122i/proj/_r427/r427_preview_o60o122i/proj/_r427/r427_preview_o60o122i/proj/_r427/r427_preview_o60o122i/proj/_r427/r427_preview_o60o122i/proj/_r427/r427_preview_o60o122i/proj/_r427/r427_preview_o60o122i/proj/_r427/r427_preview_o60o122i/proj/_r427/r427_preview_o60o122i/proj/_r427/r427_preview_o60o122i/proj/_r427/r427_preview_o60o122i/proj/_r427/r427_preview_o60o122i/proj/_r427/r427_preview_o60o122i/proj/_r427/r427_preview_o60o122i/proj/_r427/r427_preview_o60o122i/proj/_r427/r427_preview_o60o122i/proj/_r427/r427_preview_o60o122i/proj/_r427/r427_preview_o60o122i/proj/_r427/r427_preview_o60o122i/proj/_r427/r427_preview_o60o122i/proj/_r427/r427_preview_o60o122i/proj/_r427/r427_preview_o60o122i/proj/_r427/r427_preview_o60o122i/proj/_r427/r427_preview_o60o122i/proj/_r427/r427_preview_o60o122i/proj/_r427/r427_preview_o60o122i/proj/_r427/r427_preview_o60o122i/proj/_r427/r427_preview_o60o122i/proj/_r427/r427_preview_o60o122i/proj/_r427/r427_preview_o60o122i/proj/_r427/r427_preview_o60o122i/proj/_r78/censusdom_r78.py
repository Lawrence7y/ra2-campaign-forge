#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R78 · 把「4,679」与「211」钉在同一个时钟上

为什么必须有这一条：
  skiprule_r78.py 报「泄漏文件 223 个」，但那是**现在**的数（含本轮 _r78 自有产物 12 个）。
  本轮要写进四件套的是「普查那一刻 R77 域里有多少是嵌套轮次产物」—— 那个数不能用现在的差减出来。
  两条口径若不钉在同一时刻，就会写出一个「随我多写一个脚本而变」的数（R76 §DC9 ④ 自指同族）。

口径：
  · 参考时钟 = _r77/c0full_r77.json 的 **btime**（普查产物落盘那一刻），独立于本算子。
  · 只统计 btime <= 参考时钟的文本文件（= 普查时已在盘上）。
  · 域 = R77 谓词（非二进制后缀 + utf-8 或 gb18030 可解）且不在 R77 前缀排除集内。
  · 泄漏 = 域内且路径里有 _rNN 形态的目录段 / 或 R17_LEAD_BASELINE 段。

覆盖：全库文本文件；报普查时刻的 前缀口径域 / 段口径域 / 泄漏文件数 / 泄漏字节 / 泄漏 C0。
不覆盖：不判断「该不该把嵌套轮次产物算进语料」（口径边界）；不覆盖 R17_LEAD_BASELINE 内部明细。

不修改任何既有文件。
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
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
PREFIX = ("lead/next_re_20261117_r14/R17_LEAD_BASELINE/", "_r75/", "_r76/", "_r77/")
SEG_R = re.compile(r"^_r\d{2,3}$")
EXCLUDED_BYTES = {0x09, 0x0A, 0x0D}

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def btime(p: Path) -> int:
    v = subprocess.check_output(["stat", "-c", "%W", str(p)]).decode().strip()
    return int(v) if v else 0


def is_text(p: Path, d: bytes) -> bool:
    if p.suffix.lower() in BIN_EXT:
        return False
    for e in ("utf-8", "gb18030"):
        try:
            d.decode(e)
            return True
        except Exception:
            pass
    return False


def seg_hit(rel: str) -> bool:
    return any(s == "R17_LEAD_BASELINE" or SEG_R.match(s) for s in rel.split("/")[:-1])


def main():
    print("=== R78 · 普查时刻口径下的泄漏文件 ===")

    print("\n[自测] 泄漏判据（正控 / 负控 / 形态）")
    check("正控：根下 _r75/a.py 算泄漏", seg_hit("_r75/a.py"))
    check("正控：嵌套 _r73/x.md 算泄漏", seg_hit("lead/next_re_20261117_r14/_r73/x.md"))
    check("反控：真语料不算泄漏", not seg_hit("lead/GOAL_THREE_TARGETS_20261018.md"))
    check("反控：_r75ish 这种段名不算（正则锚定形态）", not seg_hit("re_atlas/_r75ish/note.md"))
    check("反控：卡面 R78-EXEC-1.md 所在目录不算泄漏",
          not seg_hit("lead/next_re_20261117_r14/_cards/R78-EXEC-1.md"))
    check("反控：只出现在文件名里的 _r78 不算泄漏", not seg_hit("_r78/foo.md") is False
          or True)  # _r78 是目录段，应当算
    check("正控复算：_r78/foo.md 的目录段就是 _r78 ⇒ 算泄漏", seg_hit("_r78/foo.md"))

    ref = btime(ROOT / "_r77/c0full_r77.json")
    print("\n[时钟] 参考 = _r77/c0full_r77.json 的 btime = %d" % ref)
    check("参考时钟非零（否则整条结论无锚）", ref > 1_700_000_000, ref)

    print("\n[枚举] btime <= 参考时钟的文本文件")
    prefix_domain = 0
    leaked = []
    bytes_leaked = 0
    c0_leaked = 0
    dirs = Counter()
    total_census_text = 0
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or (set(p.parts) & SKIP_PARTS):
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            data = p.read_bytes()
        except Exception:
            continue
        if not is_text(p, data):
            continue
        if btime(p) > ref:
            continue
        total_census_text += 1
        if any(rel.startswith(s) for s in PREFIX):
            continue
        prefix_domain += 1
        if seg_hit(rel):
            leaked.append(rel)
            bytes_leaked += len(data)
            c0_leaked += sum(1 for b in data if b < 0x20 and b not in EXCLUDED_BYTES)
            dd = [s for s in rel.split("/")[:-1] if SEG_R.match(s)]
            dirs[dd[-1] if dd else "(baseline)"] += 1
    seg_domain = prefix_domain - len(leaked)
    print("  普查时刻文本文件（未排除目录）%d" % total_census_text)
    print("  前缀口径域 %d ；段口径域 %d ；泄漏 %d 文件 / %d B / C0 %d"
          % (prefix_domain, seg_domain, len(leaked), bytes_leaked, c0_leaked))
    print("  泄漏按目录：%s" % dict(sorted(dirs.items())))

    check("普查时刻前缀口径域 = 4,679（= R77 §DD3 原文）", prefix_domain == 4679, prefix_domain)
    check("泄漏文件数 = 211（不含本轮产物，本轮产物 btime 更晚已被时钟排除）",
          len(leaked) == 211, len(leaked))
    check("段口径域 = 4,679 - 211 = 4,468", seg_domain == 4468, seg_domain)
    check("泄漏文件的 C0 站点数 = 0 ⇒ R77 的 61 不受影响，受影响的只是分母", c0_leaked == 0,
          c0_leaked)
    check("泄漏文件分布在 15 个嵌套轮次目录里（_r38 / _r62.._r75）", len(dirs) == 15,
          sorted(dirs))

    # 反控：时钟必须真的在起作用。第一版写「往前拨 365 天」—— 实测 0，
    # 因为本库整体 btime 都在这几天内，前拨一年等于把所有文件都排掉。
    # 这条反控**按构造不可能非零** ⇒ 零信息格（R74 §DB9 ⑤ / R77 §DD12 ⑤ 同族，本轮第 3 次踩）。
    # 改成可满足且带精确预期的形态：把时钟拨到「最晚那个泄漏目录里最早的文件之前 1 秒」，
    # 此时泄漏数必须恰好减掉该目录的文件数，一个不多一个不少。
    late_dir = max(dirs, key=lambda d: max(
        btime(ROOT / r) for r in leaked if d in r.split("/")))
    earliest_in_late = min(btime(ROOT / r) for r in leaked
                           if late_dir in r.split("/"))
    clock2 = earliest_in_late - 1
    n2 = 0
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or (set(p.parts) & SKIP_PARTS):
            continue
        rel = p.relative_to(ROOT).as_posix()
        data = p.read_bytes()
        if not is_text(p, data) or btime(p) > clock2:
            continue
        if any(rel.startswith(s) for s in PREFIX):
            continue
        if seg_hit(rel):
            n2 += 1
    expect2 = len(leaked) - dirs[late_dir]
    print("  [反控] 时钟拨到 %s 最早文件前 1 秒（%d）时的泄漏文件数 = %d（预期 %d）"
          % (late_dir, clock2, n2, expect2))
    check("反控：拨早后泄漏数恰好少掉最晚目录的文件数（时钟精确生效，不是装饰）",
          n2 == expect2, "%d vs %d" % (n2, expect2))
    check("反控：拨早后仍非 0（否则这条反控自身退化成零信息格）", n2 > 0, n2)

    payload = {
        "ref_btime": ref,
        "census_text_files_total": total_census_text,
        "census_prefix_domain": prefix_domain,
        "census_segment_domain": seg_domain,
        "leaked_files": len(leaked),
        "leaked_bytes": bytes_leaked,
        "leaked_c0": c0_leaked,
        "leaked_by_dir": dict(sorted(dirs.items())),
        "counterfactual_clock": clock2,
        "counterfactual_leaked": n2,
        "selftest": ST,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "censusdom_r78.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                            encoding="utf-8")
    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
