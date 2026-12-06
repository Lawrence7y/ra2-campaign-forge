#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77 · 快速独立复核：只数 C0 字节，不建词频表（避免 c0full 的 O(全库词) 开销）

用途：与 _r77/c0full_r77.json 里记录的 total_sites / files / per_byte 对账。
不写任何既有文件；结果打印到 stdout。
"""
import json
import pathlib
import sys
from collections import Counter

ROOT = pathlib.Path("/home/t628/projects/ra2-campaign-forge")
SKIP = (
    "lead/next_re_20261117_r14/R17_LEAD_BASELINE/",
    "_r75/", "_r76/", "_r77/",
)
BIN = {
    ".exe", ".dll", ".png", ".shp", ".zip", ".mix", ".sav", ".tlb", ".map",
    ".obj", ".bin", ".pdb", ".ico", ".jpg", ".jpeg", ".gif", ".bmp", ".7z",
    ".tar", ".gz", ".pyc",
}

tot = 0
per_file = Counter()
per_byte = Counter()
texts = 0

for p in sorted(ROOT.rglob("*")):
    if not p.is_file() or set(p.parts) & {"__pycache__", ".git"}:
        continue
    rel = p.relative_to(ROOT).as_posix()
    if any(rel.startswith(s) for s in SKIP):
        continue
    if p.suffix.lower() in BIN:
        continue
    d = p.read_bytes()
    ok = False
    for enc in ("utf-8", "gb18030"):
        try:
            d.decode(enc)
            ok = True
            break
        except Exception:
            pass
    if not ok:
        continue
    texts += 1
    c = Counter(b for b in d if b < 0x20 and b not in (0x09, 0x0A, 0x0D))
    if c:
        n = sum(c.values())
        per_file[rel] = n
        per_byte.update(c)
        tot += n

print("FAST recount: text_files = %d ; sites = %d ; files_with_sites = %d"
      % (texts, tot, len(per_file)))
print("per_byte:", {("0x%02x" % k): v for k, v in sorted(per_byte.items())})
for k, v in per_file.most_common():
    print("  %-72s %d" % (k, v))

jp = ROOT / "_r77" / "c0full_r77.json"
j = json.loads(jp.read_text(encoding="utf-8"))
print("\nJSON: total = %d ; files = %d ; per_byte = %s ; selftest = %s"
      % (j["total_sites"], j["files"], j["per_byte"], j["selftest"]))
ok = (tot == j["total_sites"]
      and len(per_file) == j["files"]
      and {("0x%02x" % k): v for k, v in sorted(per_byte.items())} == j["per_byte"])
print("MATCH:", ok)
sys.exit(0 if ok else 1)
