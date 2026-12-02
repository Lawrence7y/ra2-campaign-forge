#!/usr/bin/env python3
# R293X-B tool 1/3: streaming TSV extraction. No Capstone detail objects are
# materialised for the whole image; only the two windows plus a handful of
# anchor VAs are retained.
import json, os

TSV = '_r281_lead/insn.tsv'
OUTDIR = '_r293/r293x/cardB'
os.makedirs(OUTDIR, exist_ok=True)

RANGES = {
    'sentinel_0x59e2c0_0x59e330': (0x59e2c0, 0x59e330),
    'window_0x59e533_0x59e62f': (0x59e533, 0x59e62f),
}
# VAs outside both ranges that the analysis must cite.
EXTRA_VAS = {0x59e2b7, 0x578290, 0x5f1966, 0x59e30f, 0x59e314, 0x59e316}

rows = {k: [] for k in RANGES}
extras = {}
aa0e18_writes = []
nlines = 0

with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        nlines += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        try:
            va = int(p[0], 16)
        except ValueError:
            continue
        rec = {
            'va': '0x%08x' % va,
            'hexbytes': p[1],
            'mnemonic': p[2],
            'operands': p[3] if len(p) > 3 else '',
        }
        for k, (a, b) in RANGES.items():
            if a <= va <= b:
                rows[k].append(rec)
        if va in EXTRA_VAS:
            extras['0x%08x' % va] = rec
        # Global write points of the global [0xaa0e18] slot.
        if p[2] == 'mov' and p[3].strip().startswith('dword ptr [0xaa0e18]'):
            aa0e18_writes.append(rec)

out = {
    'tsv': TSV,
    'tsv_lines': nlines,
    'ranges': {},
    'extras': extras,
    'aa0e18_writes': aa0e18_writes,
}
for k, v in rows.items():
    out['ranges'][k] = {'count': len(v), 'instructions': v}

with open(os.path.join(OUTDIR, 'extract.json'), 'w', encoding='utf-8') as f:
    json.dump(out, f, indent=2, ensure_ascii=False)

print('[extract] tsv_lines=%d' % nlines)
for k in RANGES:
    print('[extract] %s count=%d' % (k, out['ranges'][k]['count']))
print('[extract] extras=%d aa0e18_writes=%d' % (len(extras), len(aa0e18_writes)))
