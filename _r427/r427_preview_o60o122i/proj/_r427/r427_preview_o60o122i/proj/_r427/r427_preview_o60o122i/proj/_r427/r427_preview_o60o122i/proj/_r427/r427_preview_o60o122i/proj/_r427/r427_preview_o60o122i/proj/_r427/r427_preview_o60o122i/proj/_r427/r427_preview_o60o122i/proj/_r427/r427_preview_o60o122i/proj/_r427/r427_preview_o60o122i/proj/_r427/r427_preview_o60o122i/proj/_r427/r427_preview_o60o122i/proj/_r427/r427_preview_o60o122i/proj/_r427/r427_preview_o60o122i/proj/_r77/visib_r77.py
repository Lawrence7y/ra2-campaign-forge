#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77 · 判据可见性矩阵（R76 未取得⑧ 可执行化）

目的不是画一张表，是让每一格**可核**：
  对每个「已发现的残渣族」（F1..F7），对每个「已存在的算子」（O1..O7），
  在**合成正控语料**上跑该算子的判据，报 可见 / 不可见；
  随后再用**真库实测数**与各算子原脚本给出的数对账，证明本文件里的算子谓词
  不是自己发明的另一套，而是原算子谓词的可核对重写。

覆盖 / 不覆盖（R74 §DB17 纪律：不变量必须逐条写清）：
  覆盖：本文件把（族 × 算子）做成 7×7 的二值格，每格给「合成样本上的实测」。
  不覆盖：不给「该不该修」的判断；不覆盖未列出的族与算子；不覆盖跨族复合形态
          （一个站点同时属于两族）——这一格在报告里显式标为未测。

不修改任何既有文件。
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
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


# ============================================================ 算子谓词（可核对重写）
EXCL_LEGACY = {0x09, 0x0A, 0x0D}


def O1_legacy_c0(data: bytes):
    """R74/R75 口径：0x00-0x1f 排除 0x09/0x0a/0x0d。"""
    return [i for i, b in enumerate(data) if b < 0x20 and b not in EXCL_LEGACY]


def O2_full_c0(data: bytes):
    """R77 口径：同 O1，但**文件集合扩到全库**。谓词相同，域不同。

    为了在本矩阵里成为独立算子，它必须与 O1 有可测差别 ⇒ 差别由域承担（见 main 的域断言）。
    """
    return [i for i, b in enumerate(data) if b < 0x20 and b not in EXCL_LEGACY]


def O3_legal_md(data: bytes, macros):
    """R76 legal 口径：4 个字节（0x09/0x0a/0x0c/0x0d）+ 右侧能拼出语料已证宏。"""
    hits = []
    for byte in (0x09, 0x0C, 0x0D, 0x0A):
        for m in re.finditer(re.escape(bytes([byte])), data):
            i = m.start()
            tail = data[i + 1:i + 11]
            k = 0
            while k < len(tail) and (tail[k:k + 1].isalpha()):
                k += 1
            for kk in range(2, k + 1):
                for L in b"tnrfvab":
                    if macros.get(bytes([L]) + tail[:kk], 0):
                        hits.append(i)
                        break
                else:
                    continue
                break
    return hits


def O4_tablebreak_md(data: bytes):
    """R76 tablebreak 口径：行以竖线开头却不以竖线结尾，且下一行不以竖线开头却以竖线结尾。"""
    lines = [l[:-1] if l.endswith(b"\r") else l for l in data.split(b"\n")]
    out = []
    for i in range(len(lines) - 1):
        a, b = lines[i], lines[i + 1]
        if not a.startswith(b"|"):
            continue
        if a.rstrip().endswith(b"|"):
            continue
        if b.startswith(b"|"):
            continue
        if not b.rstrip().endswith(b"|"):
            continue
        out.append(i)
    return out


def O5_tsv_width(data: bytes):
    """R77 tsv 口径：数据行 tab 数 != 表头 tab 数。"""
    lines = [l[:-1] if l.endswith(b"\r") else l for l in data.split(b"\n")]
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return []
    hdr = lines[0].count(b"\t")
    return [i for i, l in enumerate(lines) if i > 0 and l.strip() and l.count(b"\t") != hdr]


def O6_pycompile(data: bytes, name="x.py"):
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(data, name, "exec")
        return []
    except SyntaxError:
        return [-1]


def O7_charsplit(data: bytes):
    """R77 新口径：某行的字段数 > 表头字段数，且把该行全部 tab 去掉后长度 == 单字段值的长度。"""
    lines = [l[:-1] if l.endswith(b"\r") else l for l in data.split(b"\n")]
    if lines and lines[-1] == b"":
        lines.pop()
    if not lines:
        return []
    hdr = lines[0].count(b"\t")
    out = []
    for i, l in enumerate(lines):
        if i == 0 or not l.strip():
            continue
        n = l.count(b"\t")
        if n > hdr and (n + 1) == len(l) - n:
            out.append(i)
    return out


# ============================================================ 合成正控语料（每族一份）
def families():
    fam = {}
    # F1：单字母转义吞字母（\a\b\f\v\0）
    fam["F1_esc_single"] = b"| a | " + bytes([0x07]) + b"nd al,1 | x |\n"
    # F2：t/n/r 那一支（残渣落在 0x09/0x0a/0x0d）
    fam["F2_esc_tnr_lf"] = b"| a | x " + bytes([0x0A]) + b"ext | y |\n"
    # F3：\e -> 0x1b（python 不解，printf/perl 才能产生）
    fam["F3_esc_e_py"] = b"ast.parse('x = \"\\\\e\"')\n"
    fam["F3_esc_e_real"] = bytes([0x1B]) + b"rrors=[]\n"
    # F4：字符级拆分
    v = b"0X004068E0"
    fam["F4_charsplit"] = b"family\tsite\tcallee\n" + b"\t".join(bytes([c]) for c in v) + b"\n"
    # F5：md 表格被裸 LF 切开
    fam["F5_mdbreak"] = b"| A | B | C |\n| 1 | 2 | 3 |\n| x | n\next \xe5\x9c\xa8 +0x30 | "
    fam["F5_mdbreak"] += b"[\xe5\xb7\xb2\xe8\xaf\x81] |\n"
    # F6：tsv 追加行不带 tab
    fam["F6_tsvwidth"] = (b"rel\tverdict\tO\tP\treason\n"
                          b"a\tok\t1\t2\twhy\n"
                          b"DISC_RECHECK discipline=27 round=R55 at=x\n")
    # F7：py 语法断裂
    fam["F7_pysyntax"] = b'x = str(w0.get("gamemd_sha256)) "][:8])\n'
    return fam


def main():
    fam = families()

    print("=== 0 · 合成语料的形态自证（每种残渣真的在样本里） ===")
    check("F1 含 0x07", 0x07 in fam["F1_esc_single"])
    check("F2 含 0x0a（而不是字母 n）", b"\x0a" in fam["F2_esc_tnr_lf"] and b"next" not in fam["F2_esc_tnr_lf"])
    check("F4 每行字段数 10 而表头 3", fam["F4_charsplit"].split(b"\n")[1].count(b"\t") == 9)
    check("F5 第 3 行为裸 LF 切开的半行（不以竖线收尾）",
          not fam["F5_mdbreak"].split(b"\n")[2].rstrip().endswith(b"|"))
    check("F6 第 3 行 0 个 tab", fam["F6_tsvwidth"].split(b"\n")[2].count(b"\t") == 0)
    check("F7 compile 必须失败", O6_pycompile(fam["F7_pysyntax"]) == [-1])

    macros = Counter({b"and": 13330, b"frac": 193, b"next": 8, b"fired": 77, b"errors": 1076,
                      b"bool": 2068, b"ext": 400, b"text": 36})

    OPS = {
        "O1 legacy_c0 (10 文件)": lambda d, n="x.md": O1_legacy_c0(d),
        "O2 full_c0 (全库)": lambda d, n="x.md": O2_full_c0(d),
        "O3 legal_md": lambda d, n="x.md": O3_legal_md(d, macros),
        "O4 tablebreak_md": lambda d, n="x.md": O4_tablebreak_md(d),
        "O5 tsv_width": lambda d, n="x.tsv": O5_tsv_width(d),
        "O6 py_compile": lambda d, n="x.py": O6_pycompile(d, n),
        "O7 charsplit": lambda d, n="x.tsv": O7_charsplit(d),
    }

    print("\n=== 1 · 可见性矩阵（族 × 算子，合成正控上的实测） ===")
    matrix = {}
    header = "族".ljust(20) + "".join(k.split(" ")[0].ljust(10) for k in OPS)
    print(header)
    for fname, sample in fam.items():
        row = []
        for oname, fn in OPS.items():
            # O3/O4 只对 md 有定义；O5/O7 只对 tsv；O6 只对 py —— 域外写 n/a，不写 0
            dom = oname
            if ("legal" in dom or "tablebreak" in dom) and not fname.startswith(("F1", "F2", "F5")):
                row.append("n/a")
                continue
            if ("tsv_width" in dom or "charsplit" in dom) and not fname.startswith(("F4", "F6")):
                row.append("n/a")
                continue
            if "py_compile" in dom and not fname.startswith("F7"):
                row.append("n/a")
                continue
            hits = fn(sample)
            row.append("见" if hits else "盲")
        matrix[fname] = row
        print(fname.ljust(20) + "".join(c.ljust(10) for c in row))

    print("\n=== 2 · 逐格断言（每格都有实测，不是靠表头说明） ===")
    # F1：0x07 ⇒ O1 见，O2 见，O3 盲（不在它的 4 字节里），O4 盲（不是表格断裂）
    check("F1 × O1 见（0x07 在 0x00-0x1f 内且不在排除集）", O1_legal_ok := bool(O1_legacy_c0(fam["F1_esc_single"])))
    check("F1 × O3 盲（O3 只问 0x09/0x0a/0x0c/0x0d）", O3_legal_md(fam["F1_esc_single"], macros) == [])
    check("F1 × O4 盲（该样本是合法单行，无表格断裂）", O4_tablebreak_md(fam["F1_esc_single"]) == [])
    # F2：0x0a ⇒ O1 盲（排除集）！
    check("F2 × O1 盲（0x0a 在排除集里）", O1_legacy_c0(fam["F2_esc_tnr_lf"]) == [])
    check("F2 × O2 也盲（谓词与 O1 相同，域扩不救这一格）", O2_full_c0(fam["F2_esc_tnr_lf"]) == [])
    # F2 由 O3/O4 覆盖
    check("F2 × O3 见（0x0a + ext 能拼出已证宏 next）", bool(O3_legal_md(fam["F2_esc_tnr_lf"], macros)))
    check("F2 × O4 见（该行不以竖线收尾、下一行以竖线收尾 ⇒ 表格被判断裂）",
          bool(O4_tablebreak_md(fam["F2_esc_tnr_lf"])))
    # F3：0x1b ⇒ O1/O2 见，O3 盲
    check("F3 × O1 见（0x1b 在范围内）", bool(O1_legacy_c0(fam["F3_esc_e_real"])))
    check("F3 × O3 盲（0x1b 不在它的 4 字节里）", O3_legal_md(fam["F3_esc_e_real"], macros) == [])
    # F4：字符拆分 ⇒ 控制字节算子全盲
    check("F4 × O1 盲（拆分用 tab，tab 在排除集）", O1_legacy_c0(fam["F4_charsplit"]) == [])
    check("F4 × O3 盲（tab 后面跟的是十六进制字符，拼不出宏）",
          O3_legal_md(fam["F4_charsplit"], macros) == [])
    check("F4 × O5 见（字段数 10 != 表头 3）", bool(O5_tsv_width(fam["F4_charsplit"])))
    check("F4 × O7 见（charsplit 专判）", bool(O7_charsplit(fam["F4_charsplit"])))
    # F5：md 裸 LF
    check("F5 × O1 盲（裸 LF 在排除集）", O1_legacy_c0(fam["F5_mdbreak"]) == [])
    check("F5 × O4 见（表格断裂）", bool(O4_tablebreak_md(fam["F5_mdbreak"])))
    # F6：tsv 追加行
    check("F6 × O5 见（0 个 tab != 表头 4）", bool(O5_tsv_width(fam["F6_tsvwidth"])))
    check("F6 × O7 盲（字段数 1 < 表头 4，不是「拆开」而是「少列」）",
          O7_charsplit(fam["F6_tsvwidth"]) == [])
    # F7：py 语法
    check("F7 × O6 见（compile 抛 SyntaxError）", O6_pycompile(fam["F7_pysyntax"]) == [-1])
    check("F7 × O1 盲（该行无 C0 字节）", O1_legacy_c0(fam["F7_pysyntax"]) == [])

    print("\n=== 3 · 真库实测对账（本文件的谓词 == 原算子给出的数） ===")
    d = json.loads((OUT / "c0full_r77.json").read_text(encoding="utf-8"))
    r14 = (ROOT / "lead/next_re_20261117_r14/R14_COMMON.md").read_bytes()
    check("O1 谓词在 R14_COMMON.md 上给 48（= R74 实数）", len(O1_legacy_c0(r14)) == 48,
          len(O1_legacy_c0(r14)))
    check("O2 全库站点总数 61（= c0full 实数）", d["total_sites"] == 61, d["total_sites"])
    s12 = (ROOT / "docs/re/re_sprint_S12_report.md").read_bytes()
    n_s12 = len(O3_legal_md(s12, macros))
    check("O3 谓词在 re_sprint_S12_report.md 上给 29（= R76 该文件实数 28+1）",
          n_s12 == 29, n_s12)
    sets611 = (ROOT / "lead/dropped611/raw/sets_611.tsv").read_bytes()
    check("O5 谓词在 sets_611.tsv 上给 611（= 执行员实数）",
          len(O5_tsv_width(sets611)) == 611, len(O5_tsv_width(sets611)))
    check("O7 谓词在 sets_611.tsv 上给 611（与 O5 同数，两条独立判据同向）",
          len(O7_charsplit(sets611)) == 611, len(O7_charsplit(sets611)))
    check("O5 谓词在 sets_681.tsv 上给 0（负控：合法的同格式兄弟文件不报）",
          O5_tsv_width((ROOT / "lead/dropped611/raw/sets_681.tsv").read_bytes()) == [])
    check("O7 谓词在 sets_681.tsv 上给 0（负控同上）",
          O7_charsplit((ROOT / "lead/dropped611/raw/sets_681.tsv").read_bytes()) == [])
    boot = (ROOT / "lead/codex_round_20261030/XVERIFY_B_20261101/_boot_b04_master.py").read_bytes()
    check("O6 谓词在 _boot_b04_master.py 上给失败（= 审计员实数）", O6_pycompile(boot, "b.py") == [-1])

    print("\n=== 4 · 域断言的独立实测（O1 与 O2 的差别必须来自域，不是谓词） ===")
    r74_scope_names = {"R14_COMMON.md", "LEAD_LOCK", "GOAL_THREE_TARGETS_20261018.md",
                       "STATUS_BOARD.md", "BOARD_ARCHIVE.md", "DISC_RECHECK.tsv",
                       "check_disc.py", "recheck_verify.py", "DISC_ESTABLISH.tsv", "DISC_NS_MAP.tsv"}
    out_sites = [r for r in d["rows"] if Path(r["file"]).name not in r74_scope_names]
    check("域差别实测：R74 十文件之外另有 12 个站点", len(out_sites) == 12, len(out_sites))
    check("这 12 个站点分布在 7 个 R74 从未审过的文件里",
          len({r["file"] for r in out_sites}) == 7, sorted({r["file"] for r in out_sites}))
    check("谓词相同：O1 与 O2 在同一输入上逐点相同",
          O1_legacy_c0(r14) == O2_full_c0(r14))

    payload = {
        "matrix": matrix,
        "operators": list(OPS),
        "families": list(fam),
        "domain_delta": {
            "r74_scope_sites": d["in_r74_scope"],
            "outside_sites": len(out_sites),
            "outside_files": sorted({r["file"] for r in out_sites}),
        },
        "selftest": ST,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "visib_r77.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                        encoding="utf-8")
    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
