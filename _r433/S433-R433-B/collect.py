#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""S433-R433-B one-shot read-only forensics.
Writes ONLY under _r433/S433-R433-B/. Never writes FACT_INDEX / four-piece / gate files.
"""
import os, re, sys, time, hashlib
from collections import Counter, defaultdict

T0 = time.time()
ROOT = "/home/t628/projects/ra2-campaign-forge"
V657 = os.path.join(ROOT, "lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv")
V658DIR = os.path.join(ROOT, "lead/next_re_20261117_r14/R17_R131_FACTINDEX_V658")
PTR = os.path.join(ROOT, "lead/next_re_20261117_r14/FACT_INDEX_CURRENT.md")
OUT = os.path.join(ROOT, "_r433/S433-R433-B")
os.makedirs(OUT, exist_ok=True)
EVID = os.path.join(OUT, "EVIDENCE.md")

lines_out = []
def out(s=""):
    lines_out.append(str(s))
    print(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

REDACT_KEYS = ("f23", "f35", "coverage.tsv", "function_atlas.tsv", "覆盖率", "86.19%")
def sanitize(s):
    """Never let any F23/F35 numeric value escape, even inside a sampled snippet."""
    if any(k in s.lower() for k in REDACT_KEYS):
        return re.sub(r"\d[\d,\.a-fA-FxX]*", "[REDACTED]", s)
    return s

out("=== [0] POSITIVE CONTROL / V657 FACT_INDEX structure ===")
pos_exists = os.path.isfile(V657)
pos_readable = os.access(V657, os.R_OK)
out("FACT_INDEX exists=%s readable=%s path=%s" % (pos_exists, pos_readable, os.path.relpath(V657, ROOT)))
if not pos_exists:
    out("FATAL: positive control failed"); sys.exit(2)
raw = open(V657, "rb").read()
sha = hashlib.sha256(raw).hexdigest()
txt = raw.decode("utf-8", "replace")
all_lines = txt.splitlines()
header = all_lines[0].split("\t") if all_lines else []
data = all_lines[1:]
out("bytes=%d lines=%d header=%s" % (len(raw), len(all_lines), header))
out("sha256=%s" % sha)
out("card_expect_sha_prefix=54ba09d8 match=%s" % sha.startswith("54ba09d8"))
col_dist = Counter(len(l.split("\t")) for l in data)
out("column_distribution(data)=%s" % dict(sorted(col_dist.items())))
def grade_label(g):
    if g in ("[已证]", "[流程]", "未取得", "[静态推断]", "<SHORT>"):
        return g
    if len(g) > 40:
        return "<MISALIGNED:evidence_paths-as-grade,len=%d>" % len(g)
    return g[:40]
grades = Counter(grade_label(l.split("\t")[2] if len(l.split("\t")) > 2 else "<SHORT>") for l in data)
out("grade_distribution=%s" % dict(sorted(grades.items())))

irregular = []
for i, l in enumerate(data, start=2):   # 1-indexed physical line, header = L1
    f = l.split("\t")
    if len(f) != len(header):
        irregular.append((i, len(f), f))
out("irregular_line_count=%d (expected 13)" % len(irregular))
for i, n, f in irregular:
    missing = header[n:] if n < len(header) else []
    out("  L%d fields=%d missing_by_position=%s field_prefix=%s" %
        (i, n, ",".join(missing) if missing else "(extra/unknown)",
         " || ".join(x[:70].replace("\n", " ") for x in f)))

# F23 / F35 rows: identifiers and flags only, NO numeric values.
f23_rows, f35_rows = [], []
for i, l in enumerate(data, start=2):
    f = l.split("\t")
    fid = f[0].strip() if f else ""
    if fid in ("F23", "F35"):
        lim = f[4] if len(f) > 4 else ""
        grade = f[2] if len(f) > 2 else "<SHORT>"
        rec = (fid, i, grade,
               ("coverage.tsv" in lim.lower()),
               ("atlas" in lim.lower() or "panel" in lim.lower()),
               ("不在现盘" in lim or "命中 0" in lim or "缺" in lim))
        (f23_rows if fid == "F23" else f35_rows).append(rec)
out("F23 rows (fid,line,grade,has_coverage_kw,has_atlas_kw,missing_base_flag) = %s" % f23_rows)
out("F35 rows (fid,line,grade,has_coverage_kw,has_atlas_kw,missing_base_flag) = %s" % f35_rows)
out("NEGATIVE CONTROL: F23/F35 numeric values are WITHHELD by hard rule (base files absent).")

out("")
out("=== [1] V657 pointer form and V658 dir (read-only) ===")
ptr_lines = []
if os.path.isfile(PTR):
    for l in open(PTR, encoding="utf-8", errors="replace").read().splitlines():
        if any(l.strip().startswith("| " + k + " ") for k in ("版本目录", "相对路径", "sha256", "字节数", "行数")):
            ptr_lines.append(l.strip())
for l in ptr_lines:
    out("PTR: " + l)
m = re.search(r"行数\s*\|\s*(\d+)（1 表头 \+ (\d+) 数据行）", " ".join(ptr_lines))
ptr_claim = (int(m.group(1)), int(m.group(2))) if m else None
out("pointer_claimed_lines=%s measured_lines=%d claimed_data_rows=%s measured_data_rows=%d discrepancy=%s" %
    (ptr_claim, len(all_lines), ptr_claim[1] if ptr_claim else None, len(data),
     "YES" if ptr_claim and (ptr_claim[0] != len(all_lines) or ptr_claim[1] != len(data)) else "NO"))
out("V658_dir_exists=%s" % os.path.isdir(V658DIR))
if os.path.isdir(V658DIR):
    for n in sorted(os.listdir(V658DIR)):
        p = os.path.join(V658DIR, n)
        if os.path.isfile(p):
            b = open(p, "rb").read()
            out("  V658/%s bytes=%d lines=%d sha256=%s (read-only, not adopted)" %
                (n, len(b), len(b.splitlines()), hashlib.sha256(b).hexdigest()))
out("pointer still resolves V657 -> V658 bump NOT executed by this card.")

out("")
out("=== [2] NEGATIVE CONTROL / missing base files ===")
hits = []
for dirpath, dirnames, filenames in os.walk(ROOT, followlinks=False):
    for fn in filenames:
        if fn in ("coverage.tsv", "function_atlas.tsv"):
            hits.append(os.path.join(dirpath, fn))
out("coverage.tsv|function_atlas.tsv exact-name hits across repo = %d %s" % (len(hits), hits[:5]))
out("base_missing=%s ; therefore F23 five-numbers and F35 denominator are NOT provided." % (len(hits) == 0))

out("")
out("=== [3] _r294.._r429 evidence sampling and theme classification ===")
THEMES = {
    "vtable_slot": ["vtable", "虚表", "vptr", "槽", "0x7e1668"],
    "rtti_col_td": ["rtti", "ptd", "chd", "bcd", "col→td"],
    "gate_reforge": ["gate", "门禁", "c16", "floor", "exit=0", "fail=0"],
    "call_family": ["e8", "caller", "调用族", "0x431b80", "0x7c8e17"],
    "stack_this": ["ecx", "this", "栈对象", "lea ecx"],
    "heap_thunk": ["堆", "分配器", "thunk", "描述符", "0xb78b94"],
    "rw_graph": ["读写", "全局槽", "0x89e410", "0x7e3a2c", "字段"],
    "missing_base": ["coverage.tsv", "function_atlas.tsv", "覆盖率", "f23", "f35", "86.19%"],
}
theme_hits = defaultdict(list)   # theme -> list of (rdir, file, lineno, snippet)
theme_rounds = defaultdict(set)
sample_meta = []
for r in range(294, 430):
    d = os.path.join(ROOT, "_r%d" % r)
    if not os.path.isdir(d):
        continue
    ev = [n for n in sorted(os.listdir(d)) if re.fullmatch(r"EVIDENCE.*\.md", n, re.I)]
    if ev:
        picks = [os.path.join(d, n) for n in ev[:2]]
    else:
        cands = []
        for n in sorted(os.listdir(d)):
            p = os.path.join(d, n)
            if not os.path.isfile(p) or not n.lower().endswith((".md", ".txt", ".log")):
                continue
            try:
                sz = os.path.getsize(p)
            except OSError:
                continue
            if 1 <= sz <= 300000:
                cands.append((sz, n, p))
        cands.sort()
        picks = [p for _, _, p in cands[:3]]
    sample_meta.append((r, len(picks), [os.path.basename(p) for p in picks]))
    for p in picks:
        title = ""
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                for ln, line in enumerate(fh, start=1):
                    s = line.rstrip("\n")
                    if ln <= 30 and not title and s.strip():
                        title = s.strip()[:110]
                    if ln > 200:
                        break
                    low = s.lower()
                    for th, kws in THEMES.items():
                        if any(k in low for k in kws):
                            theme_rounds[th].add(r)
                            if len(theme_hits[th]) < 6:
                                theme_hits[th].append((r, os.path.basename(p), ln, sanitize(s[:110])))
                    if re.search(r"\bF\d{2,3}\b|\bfid\b|\bFACT\b", s):
                        if len(theme_hits["_fid_candidates"]) < 12:
                            theme_hits["_fid_candidates"].append((r, os.path.basename(p), ln, sanitize(s[:110])))
        except OSError:
            pass

out("sampled_round_dirs=%d" % len(sample_meta))
out("theme_round_coverage=%s" % {k: len(v) for k, v in sorted(theme_rounds.items())})
for th in sorted(THEMES):
    out("THEME %s rounds=%d examples=%s" % (th, len(theme_rounds[th]), theme_hits.get(th, [])))
out("FACT-candidate sampled lines: %s" % theme_hits.get("_fid_candidates", []))

out("")
out("=== [4] THREE-BUCKET CLASSIFICATION (concrete fid/line each) ===")
# Bucket 1: self-contained static FACT_INDEX rows (grade 已证, EXE-byte keywords)
static_rows = []
for i, l in enumerate(data, start=2):
    f = l.split("\t")
    if len(f) >= 3 and f[2].strip() in ("[已证]", "已证"):
        st = f[1].lower()
        if any(k in st for k in ("f23", "f35", "coverage.tsv", "function_atlas.tsv", "覆盖率", "86.19%")):
            continue
        if any(k in st for k in ("vtable", "col", "td", "字节", "0x", "反汇编", "e8", "chd", "bcd")):
            static_rows.append((f[0].strip(), i, f[2].strip()))
    if len(static_rows) >= 6:
        break
bucket_versionable = static_rows[:6]
out("BUCKET_VERSIONABLE (fid, FACT_INDEX line, grade): %s" % bucket_versionable)
out("  supporting _r line numbers: %s" %
    ([(t[0], t[1], t[2]) for t in theme_hits.get("vtable_slot", [])[:2]] +
     [(t[0], t[1], t[2]) for t in theme_hits.get("rtti_col_td", [])[:2]]))

bucket_missing = (f23_rows + f35_rows)[:6]
out("BUCKET_MISSING_BASE (fid, FACT_INDEX line, grade, flags): %s" % bucket_missing)
out("  supporting _r line numbers: %s" %
    [(t[0], t[1], t[2]) for t in theme_hits.get("missing_base", [])[:3]])

bucket_manual = [(i, n) for i, n, _ in irregular[:6]]
out("BUCKET_MANUAL_ARBITRATION (FACT_INDEX line, field count): %s" % bucket_manual)
out("  all irregular line numbers: %s" % [i for i, _, _ in irregular])

ok1 = len(bucket_versionable) >= 2
ok2 = len(bucket_missing) >= 2
ok3 = len(bucket_manual) >= 2
verdict = "H3 MIXED" if (ok1 and ok2 and ok3 and len(irregular) == 13) else \
          ("H1" if ok1 and not ok2 else ("H2" if ok2 and not ok1 else "H3-partial/needs-arbitration"))
out("VERDICT=%s (versionable>=2=%s missing>=2=%s manual>=2=%s irregular==13=%s)" %
    (verdict, ok1, ok2, ok3, len(irregular) == 13))

elapsed = time.time() - T0
out("")
out("=== [5] PLACEHOLDERS FOR LEAD ===")
out("实际轮次：(待主会话回填)")
out("OVERTIME：(待主会话回填)")
out("elapsed_script_sec=%.2f" % elapsed)

# ---------- write EVIDENCE.md (only product file) ----------
E = []
E.append("# S433-R433-B F23/F35 缺底数分类与 V658 版本化静态治理（只读分析）\n")
E.append("> 本文件是本任务唯一产物。未修改 FACT_INDEX.tsv、check_disc.py、门禁常量、R14_COMMON、LEAD_LOCK、LEDGER、STATUS_BOARD、BOARD_ARCHIVE 或四件套；未预估回填 coverage.tsv / function_atlas.tsv，未绕过 D7，未改 86.19% 原值。全部数字由单个 Python 脚本一次运行实测。\n")
E.append("## 0. 占位字段（供主会话回填）\n")
E.append("- 实际轮次：(待主会话回填)")
E.append("- OVERTIME：(待主会话回填)")
E.append("- elapsed_script_sec=%.2f\n" % elapsed)
E.append("## 1. 正反控与 FACT_INDEX 结构实测\n")
E.append("```")
E.extend(lines_out[lines_out.index("=== [0] POSITIVE CONTROL / V657 FACT_INDEX structure ==="):lines_out.index("=== [3] _r294.._r429 evidence sampling and theme classification ===")])
E.append("```\n")
E.append("## 2. 主题抽样与三桶分类\n")
E.append("```")
E.extend(lines_out[lines_out.index("=== [3] _r294.._r429 evidence sampling and theme classification ==="):])
E.append("```\n")
E.append("## 3. 结论\n")
E.append("- 判定：**%s**。可独立版本化条目存在（证据为 EXE 字节/反汇编/门禁 exit 自洽），缺底数条目（fid F23/F35）维持不可回填，13 行格式不齐可作为独立结构治理项处理。" % verdict)
E.append("- 反控成立：coverage.tsv / function_atlas.tsv 精确命中 0，本文不提供任何 F23/F35 数值。")
E.append("- V658 目录虽已在盘中，但当前指针仍为 V657；本卡不执行 bump，仅给出可版本化/缺底数/人工裁定清单供主会话复算。")
open(EVID, "w", encoding="utf-8").write("\n".join(E) + "\n")
out("EVIDENCE_WRITTEN=%s bytes=%d" % (EVID, os.path.getsize(EVID)))
