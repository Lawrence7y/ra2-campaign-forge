#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77-TSV-1 执行员算子：数清仓库内 .tsv 的列宽断裂。

判定规则（本算子唯一定义，报告 TSV_EXEC.md 与之一一对应）：
  * 行切分：按字节 0x0A 切分；末尾 0x0A 之后的空串不算一行（不计数）；
    每行去掉行尾单个 0x0D（CRLF 容错）后再判定。
  * 表头行 = 第 1 个物理行（1-based 行号 1），其 tab 字节数记作 H。
  * 数据行 = 行号 >= 2 的行，去掉「空行 / 纯空白行」后，tab 数 != H 即记 1 处断裂。
  * 空行 / 纯空白行 / 末尾空串：一律不计入断裂，只计数报出。
  * 扫描根 = 仓库根（本脚本按脚本位置的上一级目录推定为仓库根）。
  * 跳过：路径含 __pycache__ 的；lead/next_re_20261117_r14/R17_LEAD_BASELINE/ 下的；_r77/ 下的。

第三步布尔量：把断裂行去掉全部 tab 后得到字符串 S；在同目录「其它文件」的每一行里
取第 3 列（tab 切分后 index 2，去行尾 CR），若存在某一列值与 S 完全相等则 yes，否则 no。

不使用任何既有脚本，不引用任何既有报告的数字。
"""

import os
import sys
import tempfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP_DIR_PREFIX = os.path.join(REPO_ROOT, "_r77") + os.sep
SKIP_SUBSTR = "R17_LEAD_BASELINE"
SKIP_NAME = "__pycache__"
PREVIEW_BYTES = 80

SELFTEST = {"n": 0, "fail": 0, "log": []}


def check(name, ok, detail=""):
    SELFTEST["n"] += 1
    if not ok:
        SELFTEST["fail"] += 1
    SELFTEST["log"].append((name, bool(ok), detail))


# ---------------------------------------------------------------- 基础工具

def read_bytes(path):
    with open(path, "rb") as f:
        return f.read()


def split_lines(data):
    """返回 (lines, trailing_newline_present)。lines 已去掉行尾单个 CR；末尾空串已丢弃。"""
    parts = data.split(b"\n")
    trailing = bool(parts) and parts[-1] == b""
    if trailing:
        parts = parts[:-1]
    return [p[:-1] if p.endswith(b"\r") else p for p in parts], trailing


def is_blank(line):
    """空行或纯空白行（空格/制表/回车）。"""
    return line.strip(b" \t\r") == b""


def tab_count(line):
    return line.count(b"\t")


def hexpreview(line, n=PREVIEW_BYTES):
    """前 n 字节，不可打印字节（<0x20 或 >0x7E）写成反斜杠 x 加两位大写十六进制。"""
    out = []
    for b in line[:n]:
        if 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append("\\x%02X" % b)
    return "".join(out)


def analyze_bytes(data):
    """对一个 tsv 的完整字节做断裂判定，返回 dict。"""
    lines, trailing = split_lines(data)
    res = {
        "n_line": len(lines),
        "trailing_newline": trailing,
        "header_tabs": None,
        "breaks": [],
        "blank_excluded": 0,
        "header_blank": False,
    }
    if not lines:
        return res
    res["header_blank"] = is_blank(lines[0])
    H = tab_count(lines[0])
    res["header_tabs"] = H
    for idx, line in enumerate(lines, start=1):
        if idx == 1:
            continue
        if is_blank(line):
            res["blank_excluded"] += 1
            continue
        t = tab_count(line)
        if t != H:
            res["breaks"].append({"line_no": idx, "tabs": t, "raw": line})
    return res


# ---------------------------------------------------------------- 扫描

def collect_tsv(root):
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != SKIP_NAME)
        for name in sorted(filenames):
            if not name.endswith(".tsv"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            if rel.startswith("_r77" + os.sep):
                continue
            if SKIP_SUBSTR in rel:
                continue
            if SKIP_NAME in rel:
                continue
            found.append(rel)
    return sorted(found)


def third_column_values(other_path):
    """同目录另一文件：返回该文件所有行的第 3 列（去行尾 CR）集合。"""
    data = read_bytes(other_path)
    lines, _ = split_lines(data)
    vals = set()
    for line in lines:
        cols = line.split(b"\t")
        if len(cols) >= 3:
            vals.add(cols[2])
    return vals


def siblings_of(rel_path, root):
    d = os.path.join(root, os.path.dirname(rel_path))
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return []
    out = []
    for n in names:
        full = os.path.join(d, n)
        if not os.path.isfile(full):
            continue
        if os.path.abspath(full) == os.path.abspath(os.path.join(root, rel_path)):
            continue
        out.append(full)
    return out


def third_column_hit(stripped, rel_path, root, cache):
    for sib in siblings_of(rel_path, root):
        if sib not in cache:
            cache[sib] = third_column_values(sib)
        if stripped in cache[sib]:
            return True, sib
    return False, None


# ---------------------------------------------------------------- 自测

def selftests():
    # 控制 (b) 正控：4 行，表头 3 列、2 行合法、1 行少一列
    with tempfile.TemporaryDirectory() as td:
        p1 = os.path.join(td, "positive.tsv")
        with open(p1, "wb") as f:
            f.write(b"a\tb\tc\n1\t2\t3\n4\t5\t6\n7\t8\n")
        r1 = analyze_bytes(read_bytes(p1))
        check("pos_control_break_count==1", len(r1["breaks"]) == 1, str(len(r1["breaks"])))
        check("pos_control_break_line_no==4",
              [b["line_no"] for b in r1["breaks"]] == [4],
              str([b["line_no"] for b in r1["breaks"]]))
        check("pos_control_break_tabs==1",
              [b["tabs"] for b in r1["breaks"]] == [1],
              str([b["tabs"] for b in r1["breaks"]]))
        check("pos_control_header_tabs==2", r1["header_tabs"] == 2, str(r1["header_tabs"]))

        # 控制 (c) 负控：全合法
        p2 = os.path.join(td, "clean.tsv")
        with open(p2, "wb") as f:
            f.write(b"a\tb\tc\n1\t2\t3\n4\t5\t6\n7\t8\t9\n")
        r2 = analyze_bytes(read_bytes(p2))
        check("neg_control_break_count==0", len(r2["breaks"]) == 0, str(len(r2["breaks"])))
        check("neg_control_n_line==4", r2["n_line"] == 4, str(r2["n_line"]))

        # 控制 (a) 空行与末行空串不得计入
        p3 = os.path.join(td, "blanks.tsv")
        with open(p3, "wb") as f:
            f.write(b"a\tb\tc\n1\t2\t3\n\n   \n4\t5\t6\n")
        r3 = analyze_bytes(read_bytes(p3))
        check("blank_excluded==2", r3["blank_excluded"] == 2, str(r3["blank_excluded"]))
        check("blank_file_breaks==0", len(r3["breaks"]) == 0, str(r3["breaks"]))
        check("no_trailing_nl_not_counted",
              analyze_bytes(b"a\tb\n1\t2")["n_line"] == 2,
              str(analyze_bytes(b"a\tb\n1\t2")["n_line"]))
        check("trailing_nl_not_counted",
              analyze_bytes(b"a\tb\n1\t2\n")["n_line"] == 2,
              str(analyze_bytes(b"a\tb\n1\t2\n")["n_line"]))
        check("crlf_stripped",
              len(analyze_bytes(b"a\tb\r\n1\t2\r\n")["breaks"]) == 0,
              str(analyze_bytes(b"a\tb\r\n1\t2\r\n")["breaks"]))

        # 十六进制转义预览可逆
        sample = b"x\ty\xff\x00z"
        esc = hexpreview(sample)
        check("hexpreview_starts_x", esc.startswith("x\\x09y"), esc)
        check("hexpreview_len", esc == "x\\x09y\\xFF\\x00z", esc)

    # 跳过规则
    rels = collect_tsv(REPO_ROOT)
    check("skip_no_r77", not any(r.startswith("_r77" + os.sep) for r in rels))
    check("skip_no_baseline", not any(SKIP_SUBSTR in r for r in rels))
    check("skip_no_pycache", not any(SKIP_NAME in r for r in rels))
    check("no_dup_rels", len(rels) == len(set(rels)), str(len(rels)))

    # 第三步列取值：同目录兄弟文件第 3 列
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "a.tsv"), "wb") as f:
            f.write(b"1\t2\t0XDEAD\n")
        with open(os.path.join(td, "b.tsv"), "wb") as f:
            f.write(b"1\t2\t0XBEEF\n")
        cache = {}
        hit, _ = third_column_hit(b"0XBEEF", "a.tsv", td, cache)
        miss, _ = third_column_hit(b"0XF00D", "a.tsv", td, cache)
        check("col3_hit_true", hit is True, str(hit))
        check("col3_miss_false", miss is False, str(miss))


# ---------------------------------------------------------------- 主流程

def main():
    rels = collect_tsv(REPO_ROOT)
    cache = {}
    rows = []
    files_with_break = 0
    total_breaks = 0
    total_blank_excluded = 0
    scanned_detail = []

    for rel in rels:
        full = os.path.join(REPO_ROOT, rel)
        data = read_bytes(full)
        r = analyze_bytes(data)
        total_blank_excluded += r["blank_excluded"]
        scanned_detail.append((rel, len(data), r["header_tabs"], r["n_line"],
                               r["trailing_newline"], len(r["breaks"]),
                               r["blank_excluded"]))
        if r["breaks"]:
            files_with_break += 1
            total_breaks += len(r["breaks"])
        for b in r["breaks"]:
            stripped = b["raw"].replace(b"\t", b"")
            ok, sib = third_column_hit(stripped, rel, REPO_ROOT, cache)
            rows.append({
                "rel": rel,
                "line_no": b["line_no"],
                "tabs": b["tabs"],
                "header_tabs": r["header_tabs"],
                "preview": hexpreview(b["raw"]),
                "stripped": stripped,
                "yes": ok,
                "sib": sib,
            })

    # ---- 自测 ----
    selftests()

    # ---- 输出 ----
    print("== 扫描清单（%d 个 .tsv）==" % len(rels))
    for rel, size, h, nl, tr, nb, bl in scanned_detail:
        print("%s\tbytes=%d\tH=%s\tlines=%d\ttrail_nl=%s\tbreaks=%d\tblank_excl=%d"
              % (rel, size, h, nl, "Y" if tr else "N", nb, bl))

    print()
    print("== 断裂定位（%d 处）==" % len(rows))
    for r in rows:
        print("%s\tline=%d\ttabs=%d\tH=%d\tpreview=%s"
              % (r["rel"], r["line_no"], r["tabs"], r["header_tabs"], r["preview"]))

    print()
    print("== 第三步 去 tab 后是否等于同目录另一文件第 3 列 ==")
    for r in rows:
        print("%s\tline=%d\tyes_or_no=%s\tsibling=%s"
              % (r["rel"], r["line_no"], "yes" if r["yes"] else "no",
                 os.path.basename(r["sib"]) if r["sib"] else "-"))

    print()
    print("SWEEP_FILES=%d" % len(rels))
    print("SWEEP_FILES_WITH_BREAK=%d" % files_with_break)
    print("SWEEP_BREAKS=%d" % total_breaks)
    print("SWEEP_BLANK_EXCLUDED=%d" % total_blank_excluded)
    print("STEP3_YES=%d" % sum(1 for r in rows if r["yes"]))
    print("STEP3_NO=%d" % sum(1 for r in rows if not r["yes"]))

    for name, ok, detail in SELFTEST["log"]:
        print("SELFTEST %s %s %s" % ("PASS" if ok else "FAIL", name, detail))
    print("自测项 %d，FAIL %d" % (SELFTEST["n"], SELFTEST["fail"]))
    return 0 if SELFTEST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
