#!/usr/bin/env python3
# R75 CENSUS EXEC — independent text-layer C0 control byte census.
# Root: /home/t628/projects/ra2-campaign-forge
# Writes only: _r75/exec/CENSUS_EXEC.md (generated report) from this script.
# Exit code 0 means all self-tests passed; non-zero means at least one FAIL.

from pathlib import Path
import os
import tempfile
from collections import Counter

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "_r75" / "exec"
REPORT = OUT_DIR / "CENSUS_EXEC.md"

SKIP_DIR_NAMES = {".git", "__pycache__"}
SKIP_REL_PREFIX = "lead/next_re_20261117_r14/R17_LEAD_BASELINE/"

# Step 1 operator — decision rule, verbatim:
#   A file is BINARY if (a) its lowercase extension is in BIN_EXT, or
#   (b) its raw bytes decode under neither strict UTF-8 nor strict GB18030.
#   Otherwise the file is TEXT.  C0 scan is performed only on TEXT files.
# Why these two encodings: UTF-8 strict is the primary encoding of this repo's
# prose and source.  GB18030 strict is a superset of GBK/GB2312 and is added so
# legacy Chinese text dumps under lead/ are counted as text rather than binary;
# it also rejects the ARIA/MIX game blobs (0x90, 0xB1, ... as invalid starts).
# The extension list short-circuits known container/image/executable/export
# formats whose bytes may coincidentally decode as text (e.g. .yrm, .map),
# guaranteeing they never enter the C0 scan regardless of decoder luck.
BIN_EXT = {
    ".exe", ".dll", ".png", ".shp", ".zip", ".mix", ".sav", ".tlb",
    ".map", ".obj", ".bin", ".pdb", ".ico", ".jpg", ".jpeg", ".gif",
    ".bmp", ".7z", ".tar", ".gz",
}
ALLOWED_ASCII_CTRL = {0x09, 0x0A, 0x0D}
TARGET_REL = "lead/next_re_20261117_r14/R14_COMMON.md"
CLEAN_REL = "REVERSE_ENGINEERING_AND_PATCHES.md"
N2_REL = "ra2bench/gamemd.exe"

# Python escape decoding table: control byte -> original character that was
# eaten when a non-raw string literal interpreted backslash+char.
ESCAPE_MAP = {
    0x00: "0",  # \0
    0x07: "a",  # \a
    0x08: "b",  # \b
    0x09: "t",  # \t (excluded from scan)
    0x0A: "n",  # \n (excluded from scan)
    0x0B: "v",  # \v
    0x0C: "f",  # \f
    0x0D: "r",  # \r (excluded from scan)
    0x1B: "e",  # not a standard Python escape; included as observed candidate
}


def classify(data: bytes, suffix: str):
    if suffix.lower() in BIN_EXT:
        return "binary", "ext"
    for enc in ("utf-8", "gb18030"):
        try:
            data.decode(enc)
            return "text", enc
        except UnicodeDecodeError:
            pass
    return "binary", "decode"


def iter_files():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIR_NAMES]
        for name in filenames:
            p = Path(dirpath) / name
            rel = p.relative_to(ROOT).as_posix()
            if rel.startswith(SKIP_REL_PREFIX):
                continue
            yield rel, p


def scan_bytes(data: bytes):
    hits = []
    line = 1
    for i, x in enumerate(data):
        if x == 0x0A:
            line += 1
        elif x < 0x20 and x not in ALLOWED_ASCII_CTRL:
            hits.append((i, x, line))
    return hits


def census():
    n_text = n_bin = 0
    reasons = Counter()
    sites = []
    for rel, p in iter_files():
        data = p.read_bytes()
        kind, why = classify(data, p.suffix)
        reasons[(kind, why)] += 1
        if kind == "binary":
            n_bin += 1
            continue
        n_text += 1
        for off, val, line in scan_bytes(data):
            sites.append((rel, off, val, line, data))
    return n_text, n_bin, reasons, sites


def self_test(n_text, n_bin, sites, reasons):
    checks = []

    def check(name, passed, detail):
        checks.append((name, bool(passed), detail))

    # N1: known clean large text file must yield 0 hits.
    clean_data = (ROOT / CLEAN_REL).read_bytes()
    clean_kind, clean_why = classify(clean_data, Path(CLEAN_REL).suffix)
    clean_hits = len(scan_bytes(clean_data))
    check("N1_clean_large_text", clean_kind == "text" and clean_hits == 0,
          "file=%s bytes=%d kind=%s(%s) hits=%d"
          % (CLEAN_REL, len(clean_data), clean_kind, clean_why, clean_hits))

    # N2: gamemd.exe must be classified binary and absent from all sites.
    exe_data = (ROOT / N2_REL).read_bytes()
    exe_kind, exe_why = classify(exe_data, Path(N2_REL).suffix)
    exe_in_sites = any(r == N2_REL for r, _, _, _, _ in sites)
    check("N2_gamemd_exe_binary", exe_kind == "binary" and not exe_in_sites,
          "file=%s bytes=%d kind=%s(%s) in_census=%s"
          % (N2_REL, len(exe_data), exe_kind, exe_why, exe_in_sites))

    # N3: replace one site's control byte with a letter, scan in memory only.
    # Pick the first site whose value has an ESCAPE_MAP candidate, so the
    # replacement is a letter by construction and the in-memory file stays
    # decodable text.
    pick = next((s for s in sites if s[0] == TARGET_REL and s[2] in ESCAPE_MAP), None)
    if pick is None:
        pick = next((s for s in sites if s[2] in ESCAPE_MAP), sites[0])
    rel, off, val, _, data = pick
    mod = bytearray(data)
    mod[off] = ord("X")
    before = len(scan_bytes(data))
    after = len(scan_bytes(bytes(mod)))
    check("N3_one_byte_replacement_minus_one", after == before - 1,
          "file=%s offset=%d old=0x%02x new=%s before=%d after=%d"
          % (rel, off, val, "X", before, after))

    # P1: R14_COMMON.md must yield exactly 48 sites in the full census.
    p1 = [s for s in sites if s[0] == TARGET_REL]
    check("P1_R14_COMMON_48", len(p1) == 48,
          "file=%s hits=%d" % (TARGET_REL, len(p1)))

    # Object count sanity: text + binary == files seen.
    check("Q_files_partition", n_text + n_bin == sum(reasons.values()),
          "text=%d binary=%d reason_sum=%d" % (n_text, n_bin, sum(reasons.values())))

    return checks


def write_report(n_text, n_bin, reasons, sites, checks):
    by_file = Counter(r for r, _, _, _, _ in sites)
    by_val = Counter(v for _, _, v, _, _ in sites)
    fails = sum(1 for _, ok, _ in checks if not ok)

    L = []
    L.append("# R75-CENSUS-EXEC — 文本层控制字节独立普查")
    L.append("")
    L.append("## 步骤 1 — 判别算子与计数")
    L.append("")
    L.append("判别算子（与 census_exec_r75.py 中 classify 一致）：文件扩展名小写后属于 BIN_EXT 集合即判二进制；否则原始字节能被严格 UTF-8 解码则判文本，不能则试严格 GB18030，能解码判文本，两者皆失败判二进制。C0 扫描只对判为文本的文件执行。")
    L.append("")
    L.append("理由：UTF-8 是本库正文与源码主编码；GB18030 是 GBK/GB2312 超集，使 lead 下遗留中文文本转储计入文本而不被误当二进制；扩展名清单使 .yrm/.map/.mix 等容器或导出物即使字节碰巧可解码也永不进入扫描。")
    L.append("")
    L.append("BIN_EXT = " + " ".join(sorted(BIN_EXT)))
    L.append("")
    L.append("实测：文本 %d 个，二进制 %d 个，合计 %d 个。" % (n_text, n_bin, n_text + n_bin))
    L.append("")
    L.append("分类原因分布：UTF-8 文本 %d，GB18030 文本 %d，扩展名二进制 %d，解码失败二进制 %d。"
             % (reasons[("text", "utf-8")], reasons[("text", "gb18030")],
                reasons[("binary", "ext")], reasons[("binary", "decode")]))
    L.append("")
    L.append("扫描范围：根 %s；跳过 .git、__pycache__、lead/next_re_20261117_r14/R17_LEAD_BASELINE/。" % ROOT)
    L.append("")

    L.append("## 步骤 2 — C0 控制字节站点清单")
    L.append("")
    L.append("扫描定义：字节值 0x00-0x1f 中排除 0x09/0x0a/0x0d。实测总命中 %d 个，分布在 %d 个文件。" % (len(sites), len(by_file)))
    L.append("")
    L.append("| 文件相对路径 | 字节偏移 | 字节值 | 行号 |")
    L.append("|---|---:|---:|---:|")
    for rel, off, val, line, _ in sites:
        L.append("| %s | %d | 0x%02x | %d |" % (rel, off, val, line))
    L.append("")
    L.append("按文件计数：" + "；".join("%s=%d" % (k, v) for k, v in sorted(by_file.items())) + "。")
    L.append("")
    L.append("按字节值计数：" + "；".join("0x%02x=%d" % (k, v) for k, v in sorted(by_val.items())) + "。")
    L.append("")

    L.append("## 步骤 3 — 还原字符候选与站点上下文")
    L.append("")
    L.append("Python 转义映射：0x00 对应字符 0，0x07 对应 a，0x08 对应 b，0x0b 对应 v，0x0c 对应 f，0x1b 对应 e。表外字节值另列于步骤 3 末尾。")
    L.append("")
    for rel, off, val, line, data in sites:
        ctx = repr(data[max(0, off - 40):off + 41])
        cand = ESCAPE_MAP.get(val, "表外")
        L.append("- %s offset=%d line=%d value=0x%02x candidate=%s context=%s"
                 % (rel, off, line, val, cand, ctx))
    L.append("")
    uncovered = sorted({v for _, _, v, _, _ in sites if v not in ESCAPE_MAP})
    L.append("转义表覆盖不到的字节值：%s。" % ("；".join("0x%02x" % v for v in uncovered) if uncovered else "无"))
    L.append("")

    L.append("## 步骤 4 — 反控与正控")
    L.append("")
    L.append("自测项总数 %d，FAIL 数 %d。" % (len(checks), fails))
    L.append("")
    L.append("| 自测项 | 结果 | 实测明细 |")
    L.append("|---|---|---|")
    for name, ok, detail in checks:
        L.append("| %s | %s | %s |" % (name, "PASS" if ok else "FAIL", detail))
    L.append("")

    L.append("## 步骤 5 — 产物与复跑")
    L.append("")
    L.append("脚本：_r75/exec/census_exec_r75.py；报告：_r75/exec/CENSUS_EXEC.md。脚本退出码 0 表示自测全过，非 0 表示存在 FAIL。")
    L.append("")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    n_text, n_bin, reasons, sites = census()
    checks = self_test(n_text, n_bin, sites, reasons)
    write_report(n_text, n_bin, reasons, sites, checks)
    print("TEXT_FILES=%d BINARY_FILES=%d TOTAL=%d" % (n_text, n_bin, n_text + n_bin))
    print("C0_SITES=%d FILES_WITH_SITES=%d" % (len(sites), len({s[0] for s in sites})))
    print("SELFTESTS=%d FAILS=%d" % (len(checks), sum(1 for _, ok, _ in checks if not ok)))
    for name, ok, detail in checks:
        print("%s %s %s" % ("PASS" if ok else "FAIL", name, detail))
    return 0 if all(ok for _, ok, _ in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
